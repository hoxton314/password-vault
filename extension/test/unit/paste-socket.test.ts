// D72 Paste, the standalone socket client (src/offscreen/paste-socket.ts; api.md §18.5, §18.6;
// paste.md §3, §14): nonce in the URL, auth only after an `ok` verdict, the close codes, the 90 s read
// deadline, the back-off with a 1 s floor that resets after 60 s alive, re-auth before expiry.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Verdict } from "../../src/background/ip-check.js";
import { ALIVE_RESET_MS, PasteSocket, READ_DEADLINE_MS, type WsEvent, backoffMs, parseWsEvent } from "../../src/offscreen/paste-socket.js";
import { FakeClock, FakeSocket, settle } from "./paste-fakes.js";

const AUTH = JSON.stringify({ t: "auth", token: "pvs1synthetic" });

function rig(verdicts: Verdict[] = ["ok"], verdictDelayMs = 0) {
  const clock = new FakeClock();
  const budgets: number[] = [];
  const sockets: FakeSocket[] = [];
  const events: WsEvent[] = [];
  const asked: string[] = [];
  let n = 0;
  let fallback = 0;
  let gone = 0;
  let refreshed = 0;
  const s = new PasteSocket({
    url: (nonce) => `wss://vault.example.com/v1/ws?n=${nonce}`,
    open: (url) => {
      const f = new FakeSocket(url);
      sockets.push(f);
      return f;
    },
    nonce: () => `nonce${String(++n).padStart(11, "0")}`,
    verdict: async (nonce) => {
      asked.push(nonce);
      clock.now += verdictDelayMs;
      return verdicts.length > 1 ? verdicts.shift()! : verdicts[0]!;
    },
    authMessage: async (maxWaitMs) => {
      budgets.push(maxWaitMs);
      return AUTH;
    },
    refresh: async () => {
      refreshed++;
    },
    parse: (f) => parseWsEvent(f),
    onEvent: (e) => events.push(e),
    onFallback: () => fallback++,
    onSessionGone: () => gone++,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    now: () => clock.now,
    random: () => 0.5,
  });
  return {
    s,
    clock,
    sockets,
    events,
    asked,
    budgets,
    get fallback() {
      return fallback;
    },
    get gone() {
      return gone;
    },
    get refreshed() {
      return refreshed;
    },
    last: () => sockets.at(-1)!,
  };
}

async function openReady(r: ReturnType<typeof rig>, expiresIn = 300_000): Promise<FakeSocket> {
  const sock = r.last();
  sock.opened();
  await settle();
  sock.receive({ t: "ready", seq: 1, token_expires_at: r.clock.now + expiresIn });
  return sock;
}

describe("paste socket: server identity (api §18.6)", () => {
  it("puts a fresh nonce in the URL and sends the token only after an ok verdict for it", async () => {
    const r = rig(["ok"]);
    r.s.start();
    const sock = r.last();
    assert.match(sock.url, /^wss:\/\/vault\.example\.com\/v1\/ws\?n=nonce0+1$/);
    assert.deepEqual(sock.sent, [], "nothing before the handshake");
    sock.opened();
    await settle();
    assert.deepEqual(r.asked, ["nonce00000000001"]);
    assert.deepEqual(sock.sent, [AUTH]);
    sock.receive({ t: "ready", seq: 3, token_expires_at: r.clock.now + 300_000 });
    assert.deepEqual(r.events, [{ t: "ready", seq: 3, token_expires_at: r.clock.now + 300_000 }]);
    assert.equal(r.s.live, true);
  });

  it("closes without the token on a mismatch (the worker locks) and stops", async () => {
    const r = rig(["mismatch"]);
    r.s.start();
    r.last().opened();
    await settle();
    assert.deepEqual(r.last().sent, []);
    assert.notEqual(r.last().closedWith, null);
    assert.equal(r.fallback, 0);
    assert.deepEqual(r.clock.pending(), [], "no reconnect");
  });

  it("falls back to polling when the browser reports no IP for the handshake (no_ip, unseen)", async () => {
    for (const v of ["no_ip", "unseen"] as const) {
      const r = rig([v]);
      r.s.start();
      r.last().opened();
      await settle();
      assert.deepEqual(r.last().sent, [], v);
      assert.equal(r.fallback, 1, v);
      assert.deepEqual(r.clock.pending(), [], `${v}: the socket isn't used again this unlock`);
    }
  });

  it("treats a failed verdict as a network drop: reconnect with back-off and a new nonce", async () => {
    const r = rig(["failed", "ok"]);
    r.s.start();
    r.last().opened();
    await settle();
    assert.deepEqual(r.last().sent, []);
    assert.equal(await r.clock.next(), 1_000);
    assert.equal(r.sockets.length, 2);
    assert.notEqual(r.sockets[0]!.url, r.sockets[1]!.url);
    r.last().opened();
    await settle();
    assert.deepEqual(r.last().sent, [AUTH]);
  });

  it("the verdict wait and the session wait for `auth` fit the server's 10 s window (≤ 8 s in all)", async () => {
    const r = rig(["ok"], 3_000);
    r.s.start();
    r.last().opened();
    await settle();
    assert.deepEqual(r.budgets, [5_000], "8 s minus the 3 s the verdict took");
    const late = rig(["ok"], 8_500);
    late.s.start();
    late.last().opened();
    await settle();
    assert.deepEqual(late.budgets, [], "no time left: no token sent");
    assert.deepEqual(late.last().sent, []);
    assert.notEqual(late.last().closedWith, null);
    assert.equal(late.clock.pending().length, 1, "and a reconnect");
  });

  it("ignores everything before `ready`", async () => {
    const r = rig();
    r.s.start();
    const sock = r.last();
    sock.opened();
    await settle();
    sock.receive({ t: "paste", seq: 9 });
    sock.receive("not json");
    assert.deepEqual(r.events, []);
  });
});

describe("paste socket: close codes and liveness (api §18.5, paste.md §14)", () => {
  it("4403: the session is gone; no reconnect", async () => {
    const r = rig();
    r.s.start();
    (await openReady(r)).closed(4403);
    assert.equal(r.gone, 1);
    assert.deepEqual(r.clock.pending(), []);
  });

  it("4401: refresh the token, then reconnect", async () => {
    const r = rig();
    r.s.start();
    (await openReady(r)).closed(4401);
    await settle();
    assert.equal(r.refreshed, 1);
    assert.deepEqual(r.clock.pending(), [1_000]);
    await r.clock.next();
    assert.equal(r.sockets.length, 2);
  });

  it("1013 and other drops reconnect with back-off 1 s → 30 s (±20 %), with a 1 s floor", async () => {
    const r = rig();
    r.s.start();
    const waits: number[] = [];
    for (let i = 0; i < 7; i++) {
      r.last().closed(i === 0 ? 1013 : 1006);
      waits.push(await r.clock.next());
    }
    assert.deepEqual(waits, [1_000, 2_000, 4_000, 8_000, 16_000, 30_000, 30_000]);
    assert.equal(backoffMs(0, 0), 1_000, "floor: -20 % of 1 s is still 1 s");
    assert.equal(backoffMs(0, 0.999), 1_200);
    assert.equal(backoffMs(9, 0), 24_000);
    assert.equal(backoffMs(9, 0.999), 35_988);
  });

  it("the back-off resets only after a socket lived 60 s", async () => {
    const r = rig();
    r.s.start();
    for (let i = 0; i < 3; i++) {
      r.last().closed(1006);
      await r.clock.next();
    }
    assert.deepEqual(r.clock.pending(), []);
    // Lived 59 s: no reset (next wait 8 s).
    await openReady(r);
    r.clock.now += ALIVE_RESET_MS - 1_000;
    r.last().closed(1006);
    assert.equal(r.clock.pending().at(0), 8_000);
    await r.clock.next();
    // Lived 60 s: back to 1 s.
    await openReady(r);
    r.clock.now += ALIVE_RESET_MS;
    r.last().closed(1006);
    assert.equal(r.clock.pending().at(0), 1_000);
  });

  it("drops a socket with no frame for 90 s and reconnects", async () => {
    const r = rig();
    r.s.start();
    const sock = await openReady(r, 3_600_000);
    // A frame re-arms the deadline.
    r.clock.now += READ_DEADLINE_MS - 1;
    sock.receive({ t: "paste", seq: 2 });
    await r.clock.advance(READ_DEADLINE_MS - 1);
    assert.equal(sock.closedWith, null);
    await r.clock.advance(1);
    assert.equal(sock.closedWith, 4000);
    // It lived longer than 60 s, so the reconnect waits the 1 s floor.
    assert.deepEqual(r.clock.pending().slice(0, 1), [1_000]);
  });

  it("api §18.5: a socket that only gets `alive` frames (one per 30 s) is never dropped", async () => {
    const r = rig();
    r.s.start();
    const sock = await openReady(r, 3_600_000);
    for (let i = 0; i < 10; i++) {
      await r.clock.advance(30_000);
      sock.receive({ t: "alive" });
    }
    assert.equal(sock.closedWith, null, "five minutes on alive frames alone");
    assert.equal(r.sockets.length, 1);
    assert.deepEqual(r.events.map((e) => e.t), ["ready"], "nothing to act on");
    assert.deepEqual(parseWsEvent('{"t":"alive"}'), { t: "alive" });
  });

  it("refreshes the token a minute before it expires and re-sends auth on the open socket", async () => {
    const r = rig();
    r.s.start();
    const sock = await openReady(r, 300_000);
    assert.deepEqual(sock.sent, [AUTH]);
    // Frames keep it alive (the read deadline); the re-auth is due at 240 s.
    for (let i = 0; i < 4; i++) {
      await r.clock.advance(60_000);
      sock.receive({ t: "paste", seq: 2 + i });
    }
    assert.equal(r.refreshed, 1);
    assert.deepEqual(sock.sent, [AUTH, AUTH]);
    assert.equal(sock.closedWith, null);
  });

  it("stop() closes the socket and cancels every timer", async () => {
    const r = rig();
    r.s.start();
    await openReady(r);
    r.s.stop();
    assert.equal(r.last().closedWith, 1000);
    assert.deepEqual(r.clock.pending(), []);
    r.last().closed(1006);
    assert.deepEqual(r.clock.pending(), [], "a close after stop schedules nothing");
  });
});

describe("parseWsEvent", () => {
  it("passes ready/paste/vault and ignores the rest", () => {
    assert.deepEqual(parseWsEvent('{"t":"paste","seq":2}'), { t: "paste", seq: 2 });
    assert.deepEqual(parseWsEvent('{"t":"vault"}'), { t: "vault" });
    assert.deepEqual(parseWsEvent('{"t":"ready","seq":1,"token_expires_at":5}'), { t: "ready", seq: 1, token_expires_at: 5 });
    for (const j of ["", "null", '{"t":"paste"}', '{"t":"paste","seq":-1}', '{"t":"x"}']) assert.deepEqual(parseWsEvent(j), { t: "ignored" }, j);
  });
});
