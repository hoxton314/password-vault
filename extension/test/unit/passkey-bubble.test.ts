// The in-page passkey bubble (DC-7) and per-use verification (C2) in the service worker's flow, with
// fakes: the one-time token and its checks, no vault facts before the bubble asks, standalone
// "Verify" → the window (no confirm without it), paired confirm → the desktop app, the fallbacks to the
// window, lock and disconnects. Plus the message parsers and the content script's measured refusals.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { BUBBLE_CONNECT_MS, type BubblePort, PASSKEY_TIMEOUT_MS, PasskeyFlow, type PasskeyDeps, isBubblePort } from "../../src/background/passkey.js";
import type { Caller } from "../../src/background/senders.js";
import { BUBBLE_H, BUBBLE_MARGIN, BUBBLE_W, bubbleRefusal, laidOut } from "../../src/passkey/bubble-fit.js";
import { VisibilityGate } from "../../src/inline/visibility.js";
import { type Outcome, parseBubbleCommand, parseBubbleMessage, parseBubbleUpdate, parsePromptView } from "../../src/passkey/protocol.js";
import { ARM_DELAY_MS } from "../../src/passkey/ui-guard.js";
import type { SessionStateName } from "../../src/shared/messages.js";

const ORIGIN = "https://login.example.com";
const CREATE_PRE = { rp_id: "example.com", rp_name: "Example", user_name: "alex", user_display_name: "Alex", uv_required: false, excluded: false, target: { action: "new", vaults: null } };
const GET_CANDS = {
  rp_id: "example.com",
  uv_required: false,
  candidates: [
    { vault_id: "dmF1bHQ", item_id: "aXRlbQ", credential_id: "Y3JlZA", user_name: "alex", user_display_name: "Alex", title: "Example", sensitive: false },
    { vault_id: "dmF1bHQ", item_id: "aXRlbTI", credential_id: "Y3JlZDI", user_name: "ola", user_display_name: "Ola", title: "Example 2", sensitive: false },
  ],
};
const CREATE_OPTS = '{"rp":{"id":"example.com","name":"Example"},"user":{"id":"AQ","name":"alex"},"challenge":"AQ","pubKeyCredParams":[{"type":"public-key","alg":-7}]}';
const GET_OPTS = '{"challenge":"AQ"}';

class FakePort implements BubblePort {
  readonly posted: unknown[] = [];
  disconnected = false;
  private msg: Array<(m: unknown) => void> = [];
  private disc: Array<(e: string | undefined) => void> = [];
  constructor(readonly sender: { tabId: number | undefined }) {}
  post(m: unknown): void {
    if (!this.disconnected) this.posted.push(m);
  }
  onMessage(fn: (m: unknown) => void): void {
    this.msg.push(fn);
  }
  onDisconnect(fn: (e: string | undefined) => void): void {
    this.disc.push(fn);
  }
  disconnect(): void {
    this.disconnected = true;
  }
  send(m: unknown): void {
    for (const f of this.msg) f(m);
  }
  /** The other end went away (the page removed the bubble). */
  gone(): void {
    this.disconnected = true;
    for (const f of this.disc) f(undefined);
  }
  last(): Record<string, unknown> {
    return this.posted.at(-1) as Record<string, unknown>;
  }
}

interface H {
  flow: PasskeyFlow;
  calls: Array<{ method: string; params: Record<string, unknown> }>;
  opened: string[];
  shown: Array<{ tabId: number; documentId: string; token: string }>;
  closedBubbles: number;
  state: SessionStateName;
  paired: boolean;
  canShow: boolean;
  answers: Record<string, unknown>;
  failNext: string | null;
  timers: Array<{ fn: () => void; ms: number }>;
}

let counter = 0;
function harness(): H {
  const h: H = {
    flow: null as unknown as PasskeyFlow,
    calls: [],
    opened: [],
    shown: [],
    closedBubbles: 0,
    state: "unlocked",
    paired: false,
    canShow: true,
    answers: {
      passkeyCreatePreflight: CREATE_PRE,
      passkeyGetCandidates: GET_CANDS,
      passkeyCreatePrepare: null,
      passkeyCreateCommit: { result: { credential: { id: "AQ" }, vault_id: "dmF1bHQ", item_id: "aXRlbQ" }, deviceState: "ZGV2" },
      passkeyCreateDiscard: null,
      passkeyGet: { credentialJson: '{"id":"AQ"}' },
    },
    failNext: null,
    timers: [],
  };
  const deps: PasskeyDeps = {
    vault: async (method, params) => {
      h.calls.push({ method, params: params as Record<string, unknown> });
      if (h.failNext !== null && method !== "passkeyCreateDiscard") {
        const c = h.failNext;
        h.failNext = null;
        throw new Error(c);
      }
      return h.answers[method];
    },
    sessionState: () => h.state,
    openWindow: async (path) => {
      h.opened.push(path);
      return { windowId: 100 + h.opened.length, tabId: 200 + h.opened.length };
    },
    closeWindow: async () => undefined,
    persistDeviceState: async () => undefined,
    randomToken: () => (++counter).toString(16).padStart(32, "a"),
    setTimer: (fn, ms) => {
      assert.ok(ms === PASSKEY_TIMEOUT_MS || ms === BUBBLE_CONNECT_MS, `timer ${ms}`);
      const t = { fn, ms };
      h.timers.push(t);
      return t;
    },
    clearTimer: (t) => {
      h.timers = h.timers.filter((x) => x !== t);
    },
    lockNow: async () => h.flow.onLock(),
    tabState: async () => ({ active: true, windowFocused: true, windowState: "normal" }),
    now: () => 1_000_000,
    showBubble: async (tabId, documentId, token) => {
      h.shown.push({ tabId, documentId, token });
      return h.canShow;
    },
    closeBubble: async () => {
      h.closedBubbles++;
    },
    paired: () => h.paired,
  };
  h.flow = new PasskeyFlow(deps);
  return h;
}

function content(p: Partial<Extract<Caller, { kind: "content" }>> = {}): Caller {
  return { kind: "content", tabId: 7, frameId: 0, documentId: "AABBCCDDEEFF00112233445566778899", url: `${ORIGIN}/x`, topUrl: `${ORIGIN}/x`, ...p };
}
/** A registration response JSON as the desktop app would send it (UP, UV, AT, attested id = id). */
function pairedCreateCredential(rp: string, uv = true): Record<string, unknown> {
  const id = Buffer.alloc(16, 0x42);
  const len = Buffer.alloc(2);
  len.writeUInt16BE(id.length);
  const flags = 0x01 | 0x08 | 0x10 | 0x40 | (uv ? 0x04 : 0);
  const ad = Buffer.concat([createHash("sha256").update(rp).digest(), Buffer.from([flags]), Buffer.alloc(4), Buffer.alloc(16), len, id, Buffer.from([0xa0])]);
  const b = (x: Buffer): string => x.toString("base64url");
  return { id: b(id), rawId: b(id), type: "public-key", response: { authenticatorData: b(ad), clientDataJSON: "e30" } };
}

const req = (op: "create" | "get") => ({ type: "passkey.request", op, optionsJson: op === "create" ? CREATE_OPTS : GET_OPTS, delegated: false, ancestors: [] });
const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 0));
async function settle(): Promise<void> {
  for (let i = 0; i < 6; i++) await tick();
}
async function outcome(p: Promise<unknown> | null): Promise<Outcome> {
  const r = (await p) as { ok: boolean; result: Outcome };
  assert.equal(r.ok, true);
  return r.result;
}

/** Starts a request and connects a bubble that redeems its token; returns both. */
async function withBubble(h: H, op: "create" | "get" = "get"): Promise<{ res: Promise<unknown>; port: FakePort }> {
  const res = h.flow.route(req(op), content())!;
  await settle();
  const port = new FakePort({ tabId: 7 });
  h.flow.onBubblePort(port);
  port.send({ type: "pkb.hello", token: h.shown.at(-1)!.token, origin: ORIGIN });
  await settle();
  return { res, port };
}

describe("passkey bubble: token and context (DC-7)", () => {
  it("the calling document is asked to show it; nothing from the vault before the bubble asks (P4C-1)", async () => {
    const h = harness();
    void h.flow.route(req("get"), content());
    await settle();
    assert.equal(h.shown.length, 1);
    assert.equal(h.shown[0]!.documentId, "AABBCCDDEEFF00112233445566778899");
    assert.deepEqual(h.calls, [], "no vault call before the bubble checked in");
    assert.deepEqual(h.opened, [], "no window");
    h.flow.onLock();
  });

  it("refuses a hello from another tab, another origin, a token used twice; the right one gets the view", async () => {
    const h = harness();
    const res = h.flow.route(req("get"), content())!;
    await settle();
    const token = h.shown[0]!.token;
    const wrongTab = new FakePort({ tabId: 8 });
    h.flow.onBubblePort(wrongTab);
    wrongTab.send({ type: "pkb.hello", token, origin: ORIGIN });
    await settle();
    assert.ok(wrongTab.disconnected);
    // The token was spent by that attempt: one time only.
    const late = new FakePort({ tabId: 7 });
    h.flow.onBubblePort(late);
    late.send({ type: "pkb.hello", token, origin: ORIGIN });
    await settle();
    assert.ok(late.disconnected, "a spent token");
    assert.deepEqual(h.calls, []);
    // The bubble never checked in: after BUBBLE_CONNECT_MS the window takes over.
    h.timers.find((t) => t.ms === BUBBLE_CONNECT_MS)!.fn();
    await settle();
    assert.equal(h.closedBubbles, 1);
    assert.equal(h.opened.length, 1);
    h.flow.onLock();
    assert.deepEqual(await outcome(res), { action: "error", name: "NotAllowedError" });

    const h2 = harness();
    void h2.flow.route(req("get"), content());
    await settle();
    const other = new FakePort({ tabId: 7 });
    h2.flow.onBubblePort(other);
    other.send({ type: "pkb.hello", token: h2.shown[0]!.token, origin: "https://evil.example" });
    await settle();
    assert.ok(other.disconnected, "posted in by another origin (P4A-9)");
    const junk = new FakePort({ tabId: 7 });
    h2.flow.onBubblePort(junk);
    junk.send({ type: "pkb.answer", answer: "confirm", choice: 0, vaultId: null });
    await settle();
    assert.ok(junk.disconnected, "no answer before a hello");
    h2.flow.onLock();

    const h3 = harness();
    const { port } = await withBubble(h3);
    const v = port.last();
    assert.equal(v["type"], "pkb.view");
    assert.equal(v["paired"], false);
    const view = parsePromptView(v["view"])!;
    assert.equal(view.candidates.length, 2);
    assert.equal(h3.timers.filter((t) => t.ms === BUBBLE_CONNECT_MS).length, 0, "the connect timer is cleared");
    h3.flow.onLock();
  });

  it("no room for a bubble: the window at once", async () => {
    const h = harness();
    h.canShow = false;
    void h.flow.route(req("get"), content());
    await settle();
    assert.equal(h.opened.length, 1);
    h.flow.onLock();
  });
});

describe("passkey bubble: verification on every use (C2)", () => {
  it("standalone: a confirm without Verify is refused; Verify opens the window on the picked account; the MP there signs", async () => {
    const h = harness();
    const { res, port } = await withBubble(h);
    port.send({ type: "pkb.answer", answer: "confirm", choice: 1, vaultId: null });
    await settle();
    assert.deepEqual(port.last(), { type: "pkb.error", error: "verify_required" });
    assert.equal(h.calls.filter((c) => c.method === "passkeyGet").length, 0, "nothing signed");
    port.send({ type: "pkb.answer", answer: "verify", choice: 1, vaultId: null });
    await settle();
    assert.deepEqual(port.last(), { type: "pkb.status", status: "window" });
    assert.equal(h.opened.length, 1);
    const token = h.opened[0]!.split("?t=")[1]!;
    const page = { kind: "page" as const, page: "passkey" as const, tabId: 201 };
    const pv = (await h.flow.route({ type: "passkey.prompt", token }, page)) as { ok: boolean; result: unknown };
    assert.equal(parsePromptView(pv.result)!.choice, 1, "the window starts on the bubble's pick");
    // The window's confirm without the MP: the WASM refuses (uv_required), the request stays open.
    h.failNext = "uv_required";
    assert.deepEqual(await h.flow.route({ type: "passkey.answer", token, answer: "confirm", choice: 1, mp: null, vaultId: null }, page), { ok: false, error: "uv_required" });
    await h.flow.route({ type: "passkey.answer", token, answer: "confirm", choice: 1, mp: "synthetic-mp", vaultId: null }, page);
    assert.deepEqual(await outcome(res), { action: "credential", credentialJson: '{"id":"AQ"}' });
    const get = h.calls.filter((c) => c.method === "passkeyGet").at(-1)!;
    assert.equal(get.params["mp"], "synthetic-mp");
    assert.equal(get.params["credentialId"], "Y3JlZDI");
    assert.ok(port.disconnected, "the bubble's port goes with the request");
  });

  it("standalone: the OK of an excluded create needs no MP and makes nothing (InvalidStateError)", async () => {
    const h = harness();
    h.answers["passkeyCreatePreflight"] = { ...CREATE_PRE, excluded: true };
    const { res, port } = await withBubble(h, "create");
    h.failNext = "passkey_excluded";
    port.send({ type: "pkb.answer", answer: "confirm", choice: null, vaultId: null });
    assert.deepEqual(await outcome(res), { action: "error", name: "InvalidStateError" });
    assert.equal(h.calls.filter((c) => c.method === "passkeyCreateCommit").length, 0);
  });

  it("paired: confirm in the bubble → 'Confirm in the desktop app' → no MP sent; a refused prompt can be retried", async () => {
    const h = harness();
    h.paired = true;
    // Paired, the desktop app's response is checked (review B C3): a real-looking one for example.com.
    const credential = pairedCreateCredential("example.com");
    h.answers["passkeyCreateCommit"] = { result: { credential, vault_id: "dmF1bHQ", item_id: "aXRlbQ" }, deviceState: null };
    const { res, port } = await withBubble(h, "create");
    assert.equal(port.last()["paired"], true);
    port.send({ type: "pkb.answer", answer: "verify", choice: null, vaultId: null });
    await settle();
    assert.deepEqual(port.last(), { type: "pkb.error", error: "paired_mode" }, "no window paired");
    h.failNext = "desktop_not_confirmed";
    port.send({ type: "pkb.answer", answer: "confirm", choice: null, vaultId: null });
    await settle();
    assert.deepEqual(port.posted.slice(-2), [
      { type: "pkb.status", status: "desktop" },
      { type: "pkb.error", error: "desktop_not_confirmed" },
    ]);
    port.send({ type: "pkb.answer", answer: "confirm", choice: null, vaultId: null });
    assert.deepEqual(await outcome(res), { action: "credential", credentialJson: JSON.stringify(credential) });
    const prep = h.calls.filter((c) => c.method === "passkeyCreatePrepare").at(-1)!;
    assert.equal(prep.params["mp"], null);
    assert.deepEqual(h.opened, []);
  });

  it("paired: a response from the desktop app for another RP, or without UV, never reaches the page (review B C3)", async () => {
    for (const bad of [pairedCreateCredential("evil.test"), pairedCreateCredential("example.com", false)]) {
      const h = harness();
      h.paired = true;
      h.answers["passkeyCreateCommit"] = { result: { credential: bad, vault_id: "dmF1bHQ", item_id: "aXRlbQ" }, deviceState: null };
      const { res, port } = await withBubble(h, "create");
      port.send({ type: "pkb.answer", answer: "confirm", choice: null, vaultId: null });
      assert.deepEqual(await outcome(res), { action: "error", name: "NotAllowedError" });
    }
  });

  it("native, cancel, the page removing the bubble, and a lock all end the request", async () => {
    const run = async (act: (h: H, port: FakePort) => void): Promise<Outcome> => {
      const h = harness();
      const { res, port } = await withBubble(h);
      act(h, port);
      return outcome(res);
    };
    assert.deepEqual(await run((_, p) => p.send({ type: "pkb.answer", answer: "native", choice: null, vaultId: null })), { action: "native" });
    assert.deepEqual(await run((_, p) => p.send({ type: "pkb.answer", answer: "cancel", choice: null, vaultId: null })), { action: "error", name: "NotAllowedError" });
    assert.deepEqual(await run((_, p) => p.gone()), { action: "error", name: "NotAllowedError" });
    let port: FakePort | null = null;
    assert.deepEqual(
      await run((h, p) => {
        port = p;
        h.flow.onLock();
      }),
      { action: "error", name: "NotAllowedError" },
    );
    assert.ok(port!.disconnected, "a lock closes the bubble's port");
  });

  it("locked: the bubble is told so, and gets the accounts on refresh after the unlock", async () => {
    const h = harness();
    h.state = "locked";
    const { port } = await withBubble(h);
    assert.equal(parsePromptView(port.last()["view"])!.locked, true);
    assert.deepEqual(h.calls, []);
    h.state = "unlocked";
    port.send({ type: "pkb.refresh" });
    await settle();
    assert.equal(parsePromptView(port.last()["view"])!.candidates.length, 2);
    h.flow.onLock();
  });
});

describe("passkey bubble: shapes and guards", () => {
  it("parses the bubble's messages strictly", () => {
    const T = "0123456789abcdef0123456789abcdef";
    assert.deepEqual(parseBubbleCommand({ type: "passkey.bubbleShow", token: T }), { type: "passkey.bubbleShow", token: T });
    assert.equal(parseBubbleCommand({ type: "passkey.bubbleShow", token: "x" }), null);
    assert.equal(parseBubbleCommand({ type: "passkey.bubbleClose", x: 1 }), null);
    assert.ok(parseBubbleMessage({ type: "pkb.hello", token: T, origin: ORIGIN }));
    assert.equal(parseBubbleMessage({ type: "pkb.hello", token: T }), null);
    assert.ok(parseBubbleMessage({ type: "pkb.answer", answer: "verify", choice: 0, vaultId: null }));
    for (const bad of [
      { type: "pkb.answer", answer: "verify", choice: 0, vaultId: null, mp: "x" },
      { type: "pkb.answer", answer: "sign", choice: 0, vaultId: null },
      { type: "pkb.answer", answer: "confirm", choice: -1, vaultId: null },
    ]) {
      assert.equal(parseBubbleMessage(bad), null, JSON.stringify(bad));
    }
    assert.deepEqual(parseBubbleUpdate({ type: "pkb.status", status: "desktop" }), { type: "pkb.status", status: "desktop" });
    assert.equal(parseBubbleUpdate({ type: "pkb.view", view: {}, paired: false }), null);
  });

  it("the bubble's port: our passkey-bubble.html in a tab only", () => {
    const own = { id: "abcdefghijklmnopabcdefghijklmnop" };
    const s = { id: own.id, url: "chrome-extension://0f4d6c1a-dyn/passkey-bubble.html", tabId: 3, frameId: 9, documentId: "D" };
    assert.equal(isBubblePort("pvault-passkey-bubble", s, own), true);
    assert.equal(isBubblePort("pvault-notify", s, own), false);
    assert.equal(isBubblePort("pvault-passkey-bubble", { ...s, url: "chrome-extension://x/notify.html" }, own), false);
    assert.equal(isBubblePort("pvault-passkey-bubble", { ...s, tabId: undefined }, own), false);
    assert.equal(isBubblePort("pvault-passkey-bubble", { ...s, id: "other" }, own), false);
  });

  it("arming: 600 ms fully visible in one place; covered, faded or moved starts over", () => {
    const g = new VisibilityGate(ARM_DELAY_MS);
    g.update(true, 1, 0, "a");
    assert.equal(g.interactive(ARM_DELAY_MS - 1), false);
    assert.equal(g.interactive(ARM_DELAY_MS), true);
    g.update(false, 1, 700, "a"); // covered or faded: isVisible false
    assert.equal(g.interactive(2_000), false);
    g.update(true, 1, 800, "a");
    g.moved(1_000);
    assert.equal(g.interactive(1_500), false);
    assert.equal(g.interactive(1_600), true);
    g.update(true, 1, 1_700, "b"); // another place
    assert.equal(g.interactive(2_000), false);
    const unsupported = new VisibilityGate(ARM_DELAY_MS);
    unsupported.update(undefined, 1, 0);
    assert.equal(unsupported.interactive(10_000), false, "no IntersectionObserver v2: never armed");
  });

  it("where the bubble can't be shown (measured cases): no root, hidden, too small, not laid out", () => {
    const ok = { hasRoot: true, visibility: "visible", width: 1280, height: 720 };
    assert.equal(bubbleRefusal(ok), null);
    assert.equal(bubbleRefusal({ ...ok, hasRoot: false }), "no_document");
    assert.equal(bubbleRefusal({ ...ok, visibility: "hidden" }), "hidden");
    assert.equal(bubbleRefusal({ ...ok, width: 300, height: 200 }), "too_small");
    assert.equal(bubbleRefusal({ ...ok, width: BUBBLE_W + 2 * BUBBLE_MARGIN, height: BUBBLE_H + 2 * BUBBLE_MARGIN }), null);
    assert.equal(laidOut({ width: BUBBLE_W, height: BUBBLE_H }), true);
    assert.equal(laidOut({ width: 0, height: 0 }), false, "html { display: none }");
  });
});
