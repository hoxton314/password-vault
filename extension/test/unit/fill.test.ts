// Fill feature: policy (fill-policy.ts), the worker's FillService against fakes (DC-8 acks, DC-7 inline
// filtering, TOTP offer), the new messages, and the popup's pure helpers.
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { FillService } from "../../src/background/fill.js";
import { AckWaiter, FrameRegistry, frameUrls, inlineRows, isInlineEligible, manualFillAllowed, otpOffer } from "../../src/background/fill-policy.js";
import type { FrameContext } from "../../src/background/inline-tokens.js";
import { iconFor, parseOffer } from "../../src/content/fill-offer.js";
import type { Port, Sender } from "../../src/platform/index.js";
import { parseContentRequest, parseFillApply, parseFillControl, parseInlineMessage, parsePageRequest } from "../../src/shared/messages.js";
import { type MatchEntry, type MatchResult, parseFieldAnchor, parseMatchResult } from "../../src/shared/vault-types.js";
import { correctionText } from "../../src/popup/item.js";
import { parseFrames, reasonFor } from "../../src/popup/matches.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I1 = "aXRlbS0wMDAwMDAwMDAwMQ";
const I2 = "aXRlbS0wMDAwMDAwMDAwMg";
const DOC = "0123456789ABCDEF0123456789ABCDEF";
const DOC2 = "FEDCBA9876543210FEDCBA9876543210";
const FILL_ID = "00112233445566778899aabbccddeeff";

function entry(itemId: string, flags: Record<string, boolean> = {}, extra: Partial<MatchEntry> = {}): MatchEntry {
  return {
    vault_id: V,
    item_id: itemId,
    title: `t-${itemId.slice(-2)}`,
    username: "u",
    tier: "host",
    flags: { copy_only: false, cross_origin_frame: false, insecure_page: false, ...flags },
    has_totp: false,
    sensitive: false,
    stored_host: null,
    ...extra,
  };
}

describe("fill policy", () => {
  it("offers only unflagged, non-sensitive matches inline (DC-7)", () => {
    assert.ok(isInlineEligible(entry(I1)));
    for (const f of ["copy_only", "cross_origin_frame", "insecure_page", "non_unique_host", "possibly_framed", "app_unpinned"]) {
      assert.equal(isInlineEligible(entry(I1, { [f]: true })), false, f);
    }
    assert.equal(isInlineEligible(entry(I1, {}, { sensitive: true })), false);
    const rows = inlineRows({ matches: [entry(I1), entry(I2, { copy_only: true })], siblings: [entry(I2)], context_warning: null });
    assert.deepEqual(rows, [{ vault_id: V, item_id: I1, title: "t-MQ", username: "u" }]);
  });

  it("frame URLs: top = null, subframe needs the top URL", () => {
    assert.deepEqual(frameUrls(0, "https://a.test/", "https://a.test/"), { url: "https://a.test/", topUrl: null });
    assert.deepEqual(frameUrls(3, "https://b.test/", "https://a.test/"), { url: "https://b.test/", topUrl: "https://a.test/" });
    assert.equal(frameUrls(3, "https://b.test/", undefined), null);
  });

  it("manual fill only into https top frames (TM-R25, D39)", () => {
    assert.ok(manualFillAllowed(0, "https://a.test/login"));
    assert.equal(manualFillAllowed(0, "http://a.test/login"), false);
    assert.equal(manualFillAllowed(2, "https://a.test/login"), false);
  });

  it("TOTP offer: same tab, within the window, OTP field, item still a plain match", () => {
    const p = { vaultId: V, itemId: I1, title: "t", until: 1000 };
    const r: MatchResult = { matches: [entry(I1)], siblings: [], context_warning: null };
    assert.equal(otpOffer(p, true, r, 999), p);
    assert.equal(otpOffer(p, true, r, 1001), null);
    assert.equal(otpOffer(p, false, r, 0), null);
    assert.equal(otpOffer(p, true, { ...r, matches: [] }, 0), null, "another site gets no code");
    assert.equal(otpOffer(p, true, { ...r, matches: [entry(I1, { copy_only: true })] }, 0), null);
    assert.equal(otpOffer(undefined, true, r, 0), null);
  });

  it("acks count only from the addressed document (DC-8)", async () => {
    const timers: Array<() => void> = [];
    const w = new AckWaiter((fn) => timers.push(fn), () => undefined);
    const p = w.expect(FILL_ID, DOC, 5000);
    assert.equal(w.ack(FILL_ID, DOC2, "filled"), false);
    assert.equal(w.ack(FILL_ID, DOC, "filled"), true);
    assert.equal(await p, "filled");
    const q = w.expect(FILL_ID, DOC, 5000);
    timers.at(-1)!();
    assert.equal(await q, "fill_unconfirmed");
  });

  it("registry: a new top document drops the old subframes", () => {
    const reg = new FrameRegistry();
    const base = { tabId: 1, url: "https://a.test/", topUrl: "https://a.test/", login: true, otp: false, seen: 0 };
    reg.put({ ...base, frameId: 0, documentId: DOC });
    reg.put({ ...base, frameId: 5, documentId: "AA".repeat(16) });
    assert.equal(reg.frames(1).length, 2);
    reg.put({ ...base, frameId: 0, documentId: DOC2 });
    assert.deepEqual(reg.frames(1).map((f) => f.documentId), [DOC2]);
    assert.equal(reg.byDocument(1, DOC), null);
  });
});

// ---------------------------------------------------------------------------------------------------
// FillService with fakes

interface Sent {
  tabId: number;
  documentId: string;
  message: Record<string, unknown>;
}

function fakeService(opts: {
  match: (url: string) => MatchResult;
  ackFrom?: (s: Sent) => string | null;
  gone?: boolean;
  /** Runs inside `fillValues` (e.g. a lock arriving while the values are read). */
  duringFillValues?: () => void;
  vaultError?: Record<string, string>;
  afterFill?: (vaultId: string, itemId: string, pageUrl: string, top: boolean) => void;
  /** F2: the offscreen document's pure methods (`classify`, `fieldAnchor`). */
  pure?: (method: string, params: unknown) => unknown;
  /** F2: what the content script answers to `fill.teachAnchor`. */
  teachAnchor?: unknown;
  /** F2: runs when a `fill.apply` arrives, before its ack (the content script's re-scan). */
  onApply?: (fillId: string, documentId: string) => Promise<void>;
}) {
  const sent: Sent[] = [];
  const vaultCalls: Array<[string, unknown]> = [];
  const tabMsgs: Array<[number, unknown]> = [];
  let state = "unlocked";
  let locks = 0;
  let svc: FillService;
  let ctx: FrameContext | null = null;
  const timers: Array<() => void> = [];
  svc = new FillService({
    vault: async (method, params) => {
      vaultCalls.push([method, params]);
      const p = params as Record<string, string>;
      if (opts.vaultError?.[method]) throw new Error(opts.vaultError[method]);
      if (method === "match") return opts.match(p["url"]!);
      if (method === "fillValues") {
        opts.duringFillValues?.();
        return { username: "u", password: "synthetic-pw" };
      }
      if (method === "manualFillValues") return { username: "u", password: "synthetic-pw" };
      if (method === "totp" || method === "totpFor") return { code: "123456", period: 30, remaining_s: 10 };
      if (method === "addFieldCorrection") return { deviceState: null };
      if (method === "removeFieldCorrection") return { removed: true, deviceState: null };
      throw new Error("unexpected");
    },
    sessionState: () => state,
    lockNow: async () => {
      locks++;
      state = "locked";
      svc.onLock();
    },
    sendToDocument: async (tabId, documentId, message) => {
      if (opts.gone) throw new Error("No such document");
      const s = { tabId, documentId, message: message as Record<string, unknown> };
      sent.push(s);
      if (s.message["type"] === "fill.teachAnchor") return { ok: true, result: opts.teachAnchor ?? null };
      if (s.message["type"] === "fill.apply") {
        if (opts.onApply) await opts.onApply(s.message["fillId"] as string, documentId);
        const from = opts.ackFrom ? opts.ackFrom(s) : documentId;
        if (from !== null) {
          svc.onAck({ tabId, frameId: 0, documentId: from, url: "https://x/", topUrl: undefined }, s.message["fillId"] as string, "filled");
        }
        if (from !== documentId) timers.at(-1)!();
      }
      return { ok: true };
    },
    sendToTab: async (tabId, m) => {
      tabMsgs.push([tabId, m]);
    },
    activeTab: async () => ({ tabId: 1, url: "https://login.example.test/" }),
    redeem: () => ctx,
    persistDeviceState: async () => undefined,
    randomId: () => FILL_ID,
    now: () => 0,
    sleep: async () => undefined,
    setTimer: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimer: () => undefined,
    pure: async (method, params) => {
      vaultCalls.push([`pure:${method}`, params]);
      return opts.pure?.(method, params) ?? null;
    },
    allTabIds: async () => [1],
    ...(opts.afterFill ? { afterFill: opts.afterFill } : {}),
  });
  return {
    svc,
    sent,
    tabMsgs,
    vaultCalls,
    setCtx(c: FrameContext) {
      ctx = c;
    },
    lock() {
      state = "locked";
      svc.onLock();
    },
    locks: () => locks,
  };
}

function fakePort(): { port: Port; posted: unknown[]; send(m: unknown): Promise<void>; disconnected: () => boolean } {
  let handler: (m: unknown) => void = () => undefined;
  let disc = false;
  const posted: unknown[] = [];
  const sender: Sender = { id: "x", origin: undefined, url: "chrome-extension://x/inline.html", tabId: 1, tabUrl: undefined, frameId: 9, documentId: DOC2, documentLifecycle: undefined };
  const port: Port = {
    name: "pvault-inline",
    sender,
    post: (m) => posted.push(m),
    onMessage: (fn) => {
      handler = fn;
    },
    onDisconnect: () => undefined,
    disconnect: () => {
      disc = true;
    },
  };
  return {
    port,
    posted,
    async send(m) {
      handler(m);
      for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
    },
    disconnected: () => disc,
  };
}

const TOP: FrameContext = { tabId: 1, frameId: 0, documentId: DOC, url: "https://login.example.test/login", topUrl: "https://login.example.test/login" };

describe("FillService", () => {
  const withTotp: MatchResult = { matches: [entry(I1, {}, { has_totp: true }), entry(I2, { cross_origin_frame: true })], siblings: [], context_warning: null };

  it("inline: context has plain matches only; a fill goes to the token's document with its origin", async () => {
    const f = fakeService({ match: () => withTotp });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    const ctx = p.posted[0] as { matches: unknown[]; host: string };
    assert.equal(ctx.host, "login.example.test");
    assert.equal(ctx.matches.length, 1);
    await p.send({ type: "inline.fill", vaultId: V, itemId: I2 });
    assert.deepEqual(p.posted.at(-1), { type: "inline.result", ok: false, error: "not_offered_inline" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    assert.deepEqual(p.posted.at(-1), { type: "inline.result", ok: true });
    const apply = f.sent.find((s) => s.message["type"] === "fill.apply")!;
    assert.equal(apply.documentId, DOC);
    assert.equal(apply.message["origin"], "https://login.example.test");
    assert.ok(f.vaultCalls.some(([m, pr]) => m === "fillValues" && (pr as Record<string, unknown>)["url"] === TOP.url));
  });

  it("TOTP is offered after the login fill, on an OTP field of a matching frame, and filled on request", async () => {
    const f = fakeService({ match: () => withTotp });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    const otpPage: FrameContext = { ...TOP, documentId: DOC2, url: "https://login.example.test/otp" };
    assert.deepEqual(await f.svc.frameState(otpPage, false, true), { state: "unlocked", inline: 0, otp: true });
    f.setCtx(otpPage);
    const q = fakePort();
    f.svc.onInlinePort(q.port, Promise.resolve(), parseInlineMessage);
    await q.send({ type: "inline.hello", token: "cd".repeat(16), origin: "https://login.example.test" });
    assert.equal((q.posted[0] as { otp: { item_id: string } }).otp.item_id, I1);
    await q.send({ type: "inline.fillOtp", vaultId: V, itemId: I1 });
    assert.deepEqual(q.posted.at(-1), { type: "inline.result", ok: true });
    assert.equal(f.sent.at(-1)!.message["totp"], "123456");
    assert.equal(f.sent.at(-1)!.message["password"], null);
    // Used once.
    assert.equal((await f.svc.frameState(otpPage, false, true)).otp, false);
  });

  it("the code row's ring: period and seconds left (numbers only) once a TOTP result was seen, never the code", async () => {
    const f = fakeService({ match: () => withTotp });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    const otpPage: FrameContext = { ...TOP, documentId: DOC2, url: "https://login.example.test/otp" };
    await f.svc.frameState(otpPage, false, true);
    f.setCtx(otpPage);
    const open = async (): Promise<Record<string, unknown>> => {
      const q = fakePort();
      f.svc.onInlinePort(q.port, Promise.resolve(), parseInlineMessage);
      await q.send({ type: "inline.hello", token: "cd".repeat(16), origin: "https://login.example.test" });
      return (q.posted[0] as { otp: Record<string, unknown> }).otp;
    };
    // No TOTP result seen yet: no ring, and nothing was fetched to draw one.
    assert.deepEqual(Object.keys(await open()).sort(), ["item_id", "title", "username", "vault_id"]);
    assert.ok(!f.vaultCalls.some(([m]) => m === "totp" || m === "totpFor"), "no code fetched for the ring");
    // The popup's quick view got one (index.ts passes it on): the numbers only.
    f.svc.noteTotp(V, I1, { code: "123456", period: 30, remaining_s: 10 });
    const o = await open();
    assert.deepEqual(Object.keys(o).sort(), ["item_id", "period", "remaining_s", "title", "username", "vault_id"]);
    assert.equal(o["period"], 30);
    assert.equal(o["remaining_s"], 10);
    assert.ok(!JSON.stringify(o).includes("123456"), "never the code");
  });

  it("no offer on a host the item doesn't match", async () => {
    const f = fakeService({ match: (u) => (u.includes("login.example.test") ? withTotp : { matches: [], siblings: [], context_warning: null }) });
    assert.deepEqual(await f.svc.frameState({ ...TOP, url: "https://evil.test/" }, true, false), { state: "unlocked", inline: 0, otp: false });
  });

  it("drops a fill whose document is gone, and one acked by another document (DC-8)", async () => {
    const gone = fakeService({ match: () => withTotp, gone: true });
    await gone.svc.frameState(TOP, true, false);
    await assert.rejects(gone.svc.fillFrame(V, I1, DOC, "match"), /frame_gone/);
    const wrong = fakeService({ match: () => withTotp, ackFrom: () => DOC2 });
    await wrong.svc.frameState(TOP, true, false);
    await assert.rejects(wrong.svc.fillFrame(V, I1, DOC, "match"), /fill_unconfirmed/);
    const good = fakeService({ match: () => withTotp });
    await good.svc.frameState(TOP, true, false);
    assert.deepEqual(await good.svc.fillFrame(V, I1, DOC, "match"), { filled: true });
  });

  it("F1 identifier-only step: the fill asks for no password and the tab's message carries none", async () => {
    const f = fakeService({ match: () => withTotp });
    await f.svc.frameState(TOP, true, false, true);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "match"), { filled: true });
    const call = f.vaultCalls.find(([m]) => m === "fillValues")!;
    assert.equal((call[1] as Record<string, unknown>)["usernameOnly"], true, "the vault is asked for the username only");
    const apply = f.sent.find((s) => s.message["type"] === "fill.apply")!.message;
    // The fake vault still answers a password: the worker drops it anyway.
    assert.equal(apply["password"], null);
    assert.equal(apply["username"], "u");
    assert.ok(!JSON.stringify(apply).includes("synthetic-pw"), "no password anywhere in the content-script message");
    // An ordinary login frame is unchanged.
    const g = fakeService({ match: () => withTotp });
    await g.svc.frameState(TOP, true, false);
    await g.svc.fillFrame(V, I1, DOC, "match");
    assert.equal(g.sent.find((s) => s.message["type"] === "fill.apply")!.message["password"], "synthetic-pw");
    assert.equal(((g.vaultCalls.find(([m]) => m === "fillValues")![1]) as Record<string, unknown>)["usernameOnly"], undefined);
  });

  it("F1: `usernameOnly` is only taken for a login frame and only as a boolean", () => {
    assert.ok(parseContentRequest({ type: "content.fillState", login: true, otp: false, usernameOnly: true }));
    assert.equal(parseContentRequest({ type: "content.fillState", login: true, otp: false, usernameOnly: "yes" }), null);
  });

  it("item icons: a delivered fill offers the filled document's URL and whether it is the top frame", async () => {
    const seen: unknown[][] = [];
    const f = fakeService({ match: () => withTotp, afterFill: (...a) => seen.push(a) });
    await f.svc.frameState(TOP, true, false);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "match"), { filled: true });
    assert.deepEqual(seen, [[V, I1, TOP.url, true]]);
    // A subframe fill says top = false (icon-capture.ts then reads nothing).
    const sub = { ...TOP, frameId: 4, documentId: DOC2, url: "https://login.example.test/frame" };
    await f.svc.frameState(sub, true, false);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC2, "match"), { filled: true });
    assert.deepEqual(seen.at(-1), [V, I1, sub.url, false]);
    // Inline fills too.
    f.setCtx(TOP);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    assert.deepEqual(seen.at(-1), [V, I1, TOP.url, true]);
  });

  it("item icons: no capture after 'Fill once' (sibling) or a TM-R25 manual fill, only for an item saved for the page", async () => {
    const seen: unknown[][] = [];
    const f = fakeService({ match: () => withTotp, afterFill: (...a) => seen.push(a) });
    await f.svc.frameState(TOP, true, false);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "sibling"), { filled: true });
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "manual"), { filled: true });
    assert.deepEqual(seen, []);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "match"), { filled: true });
    assert.equal(seen.length, 1);
  });

  it("item icons: no capture for a fill that wasn't delivered, and a throwing hook never fails the fill", async () => {
    const seen: unknown[][] = [];
    const wrong = fakeService({ match: () => withTotp, ackFrom: () => DOC2, afterFill: (...a) => seen.push(a) });
    await wrong.svc.frameState(TOP, true, false);
    await assert.rejects(wrong.svc.fillFrame(V, I1, DOC, "match"), /fill_unconfirmed/);
    assert.deepEqual(seen, []);
    const throwing = fakeService({
      match: () => withTotp,
      afterFill: () => {
        throw new Error("icon_boom");
      },
    });
    await throwing.svc.frameState(TOP, true, false);
    assert.deepEqual(await throwing.svc.fillFrame(V, I1, DOC, "match"), { filled: true });
  });

  it("refuses manual fill on http pages and in frames", async () => {
    const f = fakeService({ match: () => withTotp });
    await f.svc.frameState({ ...TOP, url: "http://login.example.test/" }, true, false);
    await assert.rejects(f.svc.fillFrame(V, I1, DOC, "manual"), /manual_fill_not_allowed/);
  });

  it("manual fill asks the binding's manualFillValues with the frame's context (review B C4)", async () => {
    const f = fakeService({ match: () => withTotp });
    await f.svc.frameState(TOP, true, false);
    assert.deepEqual(await f.svc.fillFrame(V, I1, DOC, "manual"), { filled: true });
    assert.deepEqual(f.vaultCalls.find(([m]) => m === "manualFillValues")?.[1], { vaultId: V, itemId: I1, url: TOP.url, topUrl: null });
    assert.ok(!f.vaultCalls.some(([m]) => m === "copy"));
  });

  it("P4A-7 (regression): values read before a lock are never delivered; lock closes open inline iframes", async () => {
    let f: ReturnType<typeof fakeService> | null = null;
    f = fakeService({ match: () => withTotp, duringFillValues: () => f!.lock() });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    await assert.rejects(f.svc.fillFrame(V, I1, DOC, "match"), /locked/);
    assert.equal(f.sent.filter((s) => s.message["type"] === "fill.apply").length, 0, "nothing sent after the lock");

    const g = fakeService({ match: () => withTotp });
    g.setCtx(TOP);
    await g.svc.frameState(TOP, true, false);
    const p = fakePort();
    g.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    g.lock();
    await new Promise((r) => setImmediate(r));
    assert.ok(p.disconnected(), "the inline port is closed");
    assert.ok(g.sent.some((s) => s.documentId === DOC && s.message["type"] === "fill.closeInline"), "the iframe is removed from its page");
  });

  it("P4A-9 (regression): an inline token posted in by another origin is refused", async () => {
    const f = fakeService({ match: () => withTotp });
    f.setCtx(TOP);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://evil.example" });
    assert.ok(p.disconnected());
    assert.equal(p.posted.length, 0);
  });

  it("P4B-6: the third wrong MP (reauth_locked) locks the vault", async () => {
    const f = fakeService({ match: () => withTotp, vaultError: { reauthenticate: "reauth_locked" } });
    await assert.rejects(f.svc.reauth(V, I1, [1, 2, 3]), /reauth_locked/);
    assert.equal(f.locks(), 1);
  });
});

describe("fill messages", () => {
  it("page requests", () => {
    for (const m of [
      { type: "tab.frames" },
      { type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: DOC, mode: "sibling" },
      { type: "tab.allowFrame", vaultId: V, itemId: I1, documentId: DOC },
      { type: "vault.reauth", vaultId: V, itemId: I1, mp: [120] },
    ]) {
      assert.deepEqual(parsePageRequest(m), m);
    }
    for (const m of [
      { type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: DOC, mode: "force" },
      { type: "tab.fillFrame", vaultId: V, itemId: I1, documentId: "<x>", mode: "match" },
      { type: "tab.allowFrame", vaultId: V, itemId: I1, documentId: DOC, frameOrigin: "https://x" },
      { type: "vault.reauth", vaultId: V, itemId: I1, mp: [] },
      { type: "vault.reauth", vaultId: V, itemId: I1, mp: "x" },
      { type: "vault.reauth", vaultId: V, itemId: I1, mp: [256] },
      { type: "tab.frames", tabId: 3 },
    ]) {
      assert.equal(parsePageRequest(m), null, JSON.stringify(m));
    }
  });

  it("content requests and worker → content messages", () => {
    assert.ok(parseContentRequest({ type: "content.fillState", login: true, otp: false }));
    assert.equal(parseContentRequest({ type: "content.fillState", login: true, otp: false, url: "https://x" }), null);
    assert.ok(parseContentRequest({ type: "content.fillAck", fillId: FILL_ID, result: "filled" }));
    assert.equal(parseContentRequest({ type: "content.fillAck", fillId: FILL_ID, result: "Filled!" }), null);
    assert.ok(parseInlineMessage({ type: "inline.fillOtp", vaultId: V, itemId: I1 }));
    assert.ok(parseFillControl({ type: "fill.announce" }));
    assert.equal(parseFillControl({ type: "fill.announce", x: 1 }), null);
    const apply = { type: "fill.apply", fillId: FILL_ID, origin: "https://a.test", username: null, password: null, totp: "123456" };
    assert.ok(parseFillApply(apply));
    assert.equal(parseFillApply({ ...apply, totp: "12 34" }), null);
    assert.equal(parseFillApply({ ...apply, fillId: "x" }), null);
  });
});

describe("content offer and popup helpers", () => {
  it("P4A-3 (regression): the same icon on every login/OTP field once set up, whatever the lock or matches", () => {
    const o = (x: object) => parseOffer({ state: "unlocked", inline: 0, otp: false, ...x });
    assert.equal(iconFor("login", o({})), true);
    assert.equal(iconFor("login", o({ inline: 1 })), true);
    assert.equal(iconFor("new", o({ inline: 1 })), false);
    assert.equal(iconFor("login", o({ state: "locked" })), true);
    assert.equal(iconFor("otp", o({ state: "locked" })), true);
    assert.equal(iconFor("otp", o({ otp: true })), true);
    assert.equal(iconFor("login", o({ state: "no_device" })), false);
    assert.equal(iconFor(null, o({ inline: 3 })), false);
    assert.equal(parseOffer({ state: "unlocked", inline: -1, otp: false }), null);
  });

  it("popup reason lines name both hosts for copy-only", () => {
    const fs = parseFrames({
      frames: [{ documentId: DOC, top: false, url: "https://auth.example.org/", host: "auth.example.org", topHost: "www.example.test", login: true, matches: [entry(I1, { copy_only: true, cross_origin_frame: true })], siblings: [] }],
    })!;
    const f = fs[0]!;
    assert.equal(reasonFor(f.matches[0]!, f), "auth.example.org, inside www.example.test. Copy only.");
    assert.equal(reasonFor({ ...f.matches[0]!, flags: {}, sensitive: true }, f), "Asks for your master password.");
    assert.equal(parseFrames({ frames: [{}] }), null);
  });
});


// ---------------------------------------------------------------------------------------------------
// F2 field corrections (form-fill.md §10)

const ANCHOR = { label: "numer klienta", ordinal: 0, count: 2, input_type: "text", intent: "login" };
const FIX = { id: "Y29ycmVjdGlvbi0wMDAwMQ", kind: "username", field: ANCHOR };
const RECORD = { groups: [], buttons: [] };

describe("F2 corrections (worker)", () => {
  const withFix: MatchResult = { matches: [entry(I1, {}, { field_corrections: [FIX] }), entry(I2)], siblings: [entry("c2libGluZy0wMDAwMDAwMQ")], context_warning: null };
  const flush = async (): Promise<void> => {
    for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
  };

  it("classify: one set per match while unlocked; the plain classifier when locked or without corrections", async () => {
    const f = fakeService({ match: () => withFix });
    await f.svc.classify(TOP, RECORD);
    assert.deepEqual(f.vaultCalls.at(-1), ["pure:classify", { record: RECORD, corrections: [[FIX], []] }]);
    const g = fakeService({ match: () => ({ matches: [entry(I1)], siblings: [], context_warning: null }) });
    await g.svc.classify(TOP, RECORD);
    assert.deepEqual(g.vaultCalls.at(-1), ["pure:classify", { record: RECORD }]);
    f.lock();
    const before = f.vaultCalls.length;
    await f.svc.classify(TOP, RECORD);
    assert.deepEqual(f.vaultCalls.slice(before), [["pure:classify", { record: RECORD }]], "locked: no match call, plain");
  });

  it("classify with a fill's id: only that fill's item, only from the document it went to", async () => {
    let during: unknown[] = [];
    const f = fakeService({
      match: () => withFix,
      onApply: async (fillId, documentId) => {
        assert.ok(f.svc.isFill(documentId, fillId));
        assert.equal(f.svc.isFill(DOC2, fillId), false);
        const n = f.vaultCalls.length;
        await f.svc.classify({ ...TOP, documentId: DOC2 }, RECORD, fillId);
        await f.svc.classify(TOP, RECORD, fillId);
        during = f.vaultCalls.slice(n).filter(([m]) => m === "pure:classify");
      },
    });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.fill", vaultId: V, itemId: I1 });
    assert.deepEqual(p.posted.at(-1), { type: "inline.result", ok: true });
    // Another document presenting the id gets the plain classifier; the fill's own gets I1's set only.
    assert.deepEqual(during, [
      ["pure:classify", { record: RECORD }],
      ["pure:classify", { record: RECORD, corrections: [[FIX]] }],
    ]);
    assert.equal(f.svc.isFill(DOC, FILL_ID), false, "forgotten after the ack");
  });

  it("inline teach: anchor from the core, written through the session, then every tab reclassifies", async () => {
    const f = fakeService({ match: () => withFix, teachAnchor: { record: RECORD, group: 0, field: 1 }, pure: (m) => (m === "fieldAnchor" ? ANCHOR : null) });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.teach", vaultId: V, itemId: I1, kind: "ignore" });
    await flush();
    assert.deepEqual(p.posted.at(-1), { type: "inline.taught", ok: true });
    assert.deepEqual(f.vaultCalls.find(([m]) => m === "pure:fieldAnchor")?.[1], { record: RECORD, group: 0, field: 1 });
    assert.deepEqual(f.vaultCalls.find(([m]) => m === "addFieldCorrection")?.[1], { vaultId: V, itemId: I1, url: TOP.url, topUrl: null, anchor: ANCHOR, kind: "ignore" });
    assert.ok(f.tabMsgs.some(([, m]) => (m as { type: string }).type === "fill.reclassify"));
  });

  it("inline teach refuses an item the iframe doesn't offer, and a missing field", async () => {
    const sens: MatchResult = { matches: [entry(I1), entry(I2, {}, { sensitive: true })], siblings: [], context_warning: null };
    const f = fakeService({ match: () => sens, teachAnchor: null });
    f.setCtx(TOP);
    await f.svc.frameState(TOP, true, false);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    await p.send({ type: "inline.teach", vaultId: V, itemId: I2, kind: "username" });
    assert.deepEqual(p.posted.at(-1), { type: "inline.taught", ok: false, error: "no_match" }, "a sensitive item isn't in the iframe (DC-7)");
    await p.send({ type: "inline.teach", vaultId: V, itemId: I1, kind: "username" });
    assert.deepEqual(p.posted.at(-1), { type: "inline.taught", ok: false, error: "no_field" });
    assert.equal(f.vaultCalls.some(([m]) => m === "addFieldCorrection"), false);
  });

  it("pick mode: only for a match of the tab, one token, for that tab, the teach view on that item", async () => {
    const sens: MatchResult = { matches: [entry(I1, {}, { sensitive: true })], siblings: [], context_warning: null };
    const f = fakeService({ match: () => sens });
    await assert.rejects(f.svc.pickField(V, I2), /no_match/);
    assert.deepEqual(await f.svc.pickField(V, I1), { picking: true });
    assert.ok(f.tabMsgs.some(([t, m]) => t === 1 && (m as { type: string }).type === "fill.pick"));
    const issued: FrameContext[] = [];
    await assert.rejects(f.svc.pickToken({ ...TOP, tabId: 2 }, (c) => (issued.push(c), "t")), /no_pick/);
    assert.deepEqual(await f.svc.pickToken(TOP, (c) => (issued.push(c), "ab".repeat(16))), { token: "ab".repeat(16) });
    assert.deepEqual(issued[0]?.teach, { vaultId: V, itemId: I1 });
    await assert.rejects(f.svc.pickToken(TOP, () => "t"), /no_pick/, "one pick");
    // The teach view hides a sensitive item's title (DC-7).
    f.setCtx(issued[0]!);
    const p = fakePort();
    f.svc.onInlinePort(p.port, Promise.resolve(), parseInlineMessage);
    await p.send({ type: "inline.hello", token: "ab".repeat(16), origin: "https://login.example.test" });
    assert.deepEqual((p.posted[0] as { teach: unknown }).teach, { vault_id: V, item_id: I1, title: null });
    f.lock();
    await assert.rejects(f.svc.pickField(V, I1), /locked/);
  });

  it("remove goes through the session and reclassifies", async () => {
    const f = fakeService({ match: () => withFix });
    assert.deepEqual(await f.svc.removeCorrection(V, I1, FIX.id), { removed: true });
    assert.deepEqual(f.vaultCalls.at(-1), ["removeFieldCorrection", { vaultId: V, itemId: I1, correctionId: FIX.id }]);
    await flush();
    assert.ok(f.tabMsgs.some(([, m]) => (m as { type: string }).type === "fill.reclassify"));
  });
});

describe("F2 messages", () => {
  it("parses the new requests and refuses extra keys", () => {
    assert.ok(parseContentRequest({ type: "content.classify", record: {}, fillId: FILL_ID }));
    assert.equal(parseContentRequest({ type: "content.classify", record: {}, fillId: "x" }), null);
    assert.ok(parseContentRequest({ type: "content.inlineOpen", pick: true }));
    assert.equal(parseContentRequest({ type: "content.inlineOpen", pick: false }), null);
    assert.ok(parseInlineMessage({ type: "inline.teach", vaultId: V, itemId: I1, kind: "ignore" }));
    assert.equal(parseInlineMessage({ type: "inline.teach", vaultId: V, itemId: I1, kind: "password" }), null);
    assert.ok(parsePageRequest({ type: "tab.pickField", vaultId: V, itemId: I1 }));
    assert.ok(parsePageRequest({ type: "tab.removeCorrection", vaultId: V, itemId: I1, correctionId: FIX.id }));
    assert.equal(parsePageRequest({ type: "tab.removeCorrection", vaultId: V, itemId: I1, correctionId: "!" }), null);
    for (const t of ["fill.reclassify", "fill.pick", "fill.pickEnd", "fill.teachAnchor"]) assert.ok(parseFillControl({ type: t }), t);
  });

  it("match rows: corrections parsed; a malformed element is left out alone, never the row or the rest", () => {
    const row = { vault_id: V, item_id: I1, title: "t", username: "u", tier: "host", flags: {}, has_totp: false, sensitive: false };
    const ok = parseMatchResult(JSON.stringify({ matches: [{ ...row, field_corrections: [FIX] }], siblings: [], context_warning: null }));
    assert.deepEqual(ok?.matches[0]?.field_corrections, [FIX]);
    const bad = { ...FIX, id: "YmFkLWNvcnJlY3Rpb24", field: { ...ANCHOR, count: 0 } };
    const mixed = parseMatchResult(JSON.stringify({ matches: [{ ...row, field_corrections: [bad, FIX] }], siblings: [], context_warning: null }));
    assert.deepEqual(mixed?.matches[0]?.field_corrections, [FIX]);
    // 128 characters of emoji are 256 UTF-16 units: still read (the core counts characters).
    assert.ok(parseFieldAnchor({ ...ANCHOR, label: "😀".repeat(128) }));
    assert.equal(parseFieldAnchor({ ...ANCHOR, label: "x".repeat(257) }), null);
  });

  it("popup: a correction's text", () => {
    assert.equal(correctionText({ kind: "username", label: "numer klienta", ordinal: 0 }), '"numer klienta" → Username');
    assert.equal(correctionText({ kind: "ignore", label: "", ordinal: 2 }), "field 3 → Don't fill");
    assert.equal(correctionText({ kind: "future", label: "", ordinal: 0 }), "field 1 → Unknown (newer app)");
  });
});
