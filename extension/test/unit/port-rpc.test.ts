import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CodeError, PortRpc, type PortLike, errorCode } from "../../src/shared/port-rpc.js";
import { InlineTokens } from "../../src/background/inline-tokens.js";

function pair(): [PortLike & { drop(): void }, PortLike & { drop(): void }] {
  const mk = () => {
    const msg: Array<(m: unknown) => void> = [];
    const disc: Array<(e: string | undefined) => void> = [];
    return { msg, disc };
  };
  const a = mk();
  const b = mk();
  const port = (self: ReturnType<typeof mk>, other: ReturnType<typeof mk>) => ({
    post: (m: unknown) => queueMicrotask(() => other.msg.forEach((f) => f(structuredClone(m)))),
    onMessage: (fn: (m: unknown) => void) => self.msg.push(fn),
    onDisconnect: (fn: (e: string | undefined) => void) => self.disc.push(fn),
    drop: () => {
      self.disc.forEach((f) => f(undefined));
      other.disc.forEach((f) => f(undefined));
    },
  });
  return [port(a, b), port(b, a)];
}

describe("PortRpc", () => {
  it("calls both ways and carries error codes", async () => {
    const [pa, pb] = pair();
    const a = new PortRpc(pa, { ping: async (p) => ({ pong: p }) });
    const b = new PortRpc(pb, {
      add: async (p) => (p as number[]).reduce((x, y) => x + y, 0),
      fail: async () => {
        throw new CodeError("locked");
      },
      boom: async () => {
        throw new Error("Some internal message with details");
      },
    });
    assert.equal(await a.call("add", [1, 2, 3]), 6);
    assert.deepEqual(await b.call("ping", 7), { pong: 7 });
    await assert.rejects(a.call("fail", null), { message: "locked" });
    await assert.rejects(a.call("boom", null), { message: "internal" });
    await assert.rejects(a.call("toString", null), { message: "unknown_method" });
    await assert.rejects(a.call("missing", null), { message: "unknown_method" });
  });

  it("rejects pending calls on disconnect and times out", async () => {
    const [pa, pb] = pair();
    const a = new PortRpc(pa, {});
    new PortRpc(pb, { slow: () => new Promise(() => undefined) });
    const p = a.call("slow", null);
    pa.drop();
    await assert.rejects(p, { message: "disconnected" });
    await assert.rejects(a.call("slow", null), { message: "disconnected" });
    const [pc, pd] = pair();
    const c = new PortRpc(pc, {});
    new PortRpc(pd, { slow: () => new Promise(() => undefined) });
    await assert.rejects(c.call("slow", null, 10), { message: "timeout" });
  });

  it("errorCode keeps only snake_case codes", () => {
    assert.equal(errorCode(new Error("invalid_credentials")), "invalid_credentials");
    assert.equal(errorCode(new Error("Wrong password for alice")), "internal");
    assert.equal(errorCode("x"), "internal");
  });
});

describe("InlineTokens", () => {
  const ctx = { tabId: 3, frameId: 5, documentId: "D", url: "https://login.example/", topUrl: undefined };
  it("redeems once, in the same tab, before expiry", () => {
    let now = 0;
    let n = 0;
    const t = new InlineTokens(() => `tok${++n}`, () => now);
    const a = t.issue(ctx);
    assert.equal(t.redeem(a, 4), null);
    const b = t.issue(ctx);
    assert.deepEqual(t.redeem(b, 3), ctx);
    assert.equal(t.redeem(b, 3), null);
    const c = t.issue(ctx);
    now += 31_000;
    assert.equal(t.redeem(c, 3), null);
  });
});
