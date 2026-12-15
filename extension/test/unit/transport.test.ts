import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Verdict } from "../../src/background/ip-check.js";
import { isApiPath, makeTransport } from "../../src/offscreen/transport.js";

interface Seen {
  url: string;
  init: RequestInit;
}

function setup(verdicts: Record<string, Verdict> = {}, opts: { fail?: boolean; body?: () => Response; timeoutMs?: number; maxBodyBytes?: number; pinned?: boolean } = {}) {
  let asked = 0;
  const seen: Seen[] = [];
  let n = 0;
  let now = 1_000_000;
  const t = makeTransport({
    apiBase: "https://vault.example.com",
    nonceHeader: "pvault-req-nonce",
    fetch: async (url, init) => {
      seen.push({ url: String(url), init: init ?? {} });
      if (opts.fail) throw new TypeError("network");
      if (opts.body && !String(url).endsWith("/v1/meta")) return opts.body();
      return new Response(new Uint8Array([1, 2]), { status: 200, headers: { "Content-Type": "application/json" } });
    },
    verdict: async (nonce) => {
      asked++;
      return verdicts[nonce] ?? "ok";
    },
    nonce: () => `nonce${++n}`,
    now: () => now,
    ...(opts.timeoutMs !== undefined ? { timeoutMs: opts.timeoutMs } : {}),
    ...(opts.maxBodyBytes !== undefined ? { maxBodyBytes: opts.maxBodyBytes } : {}),
    ...(opts.pinned !== undefined ? { pinned: opts.pinned } : {}),
  });
  return { t, seen, advance: (ms: number) => (now += ms), asked: () => asked };
}

describe("transport", () => {
  it("P4B-11: every fetch carries a deadline signal; an oversize body is a transport error", async () => {
    const { t, seen } = setup({}, { body: () => new Response(new Uint8Array(2048)), maxBodyBytes: 1024 });
    await assert.rejects(t.send({ method: "GET", path: "/v1/sync", headers: [], body: null }), { message: "transport" });
    assert.ok(seen.every((s) => s.init.signal instanceof AbortSignal));
    const declared = setup({}, { body: () => new Response("x", { headers: { "content-length": "999999" } }), maxBodyBytes: 1024 });
    await assert.rejects(declared.t.send({ method: "GET", path: "/v1/sync", headers: [], body: null }), { message: "transport" });
    const fine = setup({}, { body: () => new Response(new Uint8Array(1024)), maxBodyBytes: 1024 });
    assert.equal((await fine.t.send({ method: "GET", path: "/v1/sync", headers: [], body: null })).body.byteLength, 1024);
  });

  it("sends GET /v1/meta first, then the request, each with its own nonce and safe fetch options", async () => {
    const { t, seen } = setup();
    const r = await t.send({ method: "POST", path: "/v1/auth/login", headers: [["content-type", "application/json"]], body: new Uint8Array([123, 125]) });
    assert.equal(r.status, 200);
    assert.deepEqual(r.body, new Uint8Array([1, 2]));
    assert.ok(r.headers.some(([k]) => k === "content-type"));
    assert.deepEqual(seen.map((s) => s.url), ["https://vault.example.com/v1/meta", "https://vault.example.com/v1/auth/login"]);
    for (const s of seen) {
      assert.equal(s.init.credentials, "omit");
      assert.equal(s.init.cache, "no-store");
      assert.equal(s.init.redirect, "error");
      assert.equal(s.init.referrerPolicy, "no-referrer");
    }
    const nonces = seen.map((s) => new Headers(s.init.headers).get("pvault-req-nonce"));
    assert.deepEqual(nonces, ["nonce1", "nonce2"]);
  });

  it("without a pin: no meta probe and no verdict (DNS + Web PKI only, api.md §21.3)", async () => {
    const { t, seen, asked } = setup({ nonce1: "mismatch", nonce2: "unseen" }, { pinned: false });
    const r = await t.send({ method: "POST", path: "/v1/auth/login", headers: [], body: new Uint8Array([1]) });
    assert.equal(r.status, 200);
    await t.send({ method: "GET", path: "/v1/sync", headers: [], body: null });
    assert.deepEqual(seen.map((s) => s.url), ["https://vault.example.com/v1/auth/login", "https://vault.example.com/v1/sync"]);
    assert.equal(asked(), 0);
    assert.equal(t.takeIdentityFailure(), null);
  });

  it("skips the probe while the last verification is fresh, probes again after", async () => {
    const { t, seen, advance } = setup();
    await t.send({ method: "GET", path: "/v1/sync", headers: [], body: null });
    await t.send({ method: "GET", path: "/v1/sync", headers: [], body: null });
    assert.equal(seen.length, 3);
    advance(10_000);
    await t.send({ method: "GET", path: "/v1/sync", headers: [], body: null });
    assert.equal(seen.length, 5);
    assert.ok(seen[3]!.url.endsWith("/v1/meta"));
  });

  it("never sends the real request when the meta probe came from a wrong IP", async () => {
    const { t, seen } = setup({ nonce1: "mismatch" });
    await assert.rejects(t.send({ method: "POST", path: "/v1/auth/login", headers: [], body: new Uint8Array([1]) }), { message: "server_identity" });
    assert.equal(seen.length, 1);
  });

  it("doesn't hand a response from an unverified IP to the core", async () => {
    const { t } = setup({ nonce2: "unseen" });
    await assert.rejects(t.send({ method: "GET", path: "/v1/sync", headers: [], body: null }), { message: "server_unverified" });
  });

  it("maps network failures to `transport` and refuses paths off the API", async () => {
    const { t } = setup({}, { fail: true });
    await assert.rejects(t.send({ method: "GET", path: "/v1/meta", headers: [], body: null }), { message: "transport" });
    const { t: t2, seen } = setup();
    for (const path of ["/v2/x", "https://evil.example/v1/x", "/v1/../admin", "/v1//x", "/v1/x#y", "/v1/%2e%2e/x"]) {
      await assert.rejects(t2.send({ method: "GET", path, headers: [], body: null }), { message: "transport" }, path);
    }
    await assert.rejects(t2.send({ method: "TRACE", path: "/v1/meta", headers: [], body: null }), { message: "transport" });
    await assert.rejects(t2.send({ method: "GET", path: "/v1/meta", headers: [["cookie", "a=b"]], body: null }), { message: "transport" });
    await assert.rejects(t2.send({ method: "GET", path: "/v1/meta", headers: [["pvault-req-nonce", "x"]], body: null }), { message: "transport" });
    assert.equal(seen.length, 0);
  });

  it("isApiPath", () => {
    assert.ok(isApiPath("/v1/sync?since=3"));
    assert.ok(!isApiPath("/v1"));
  });
});

describe("transport identity failure (reported by the offscreen document)", () => {
  it("remembers the last identity failure until taken, and only that", async () => {
    const { t } = setup({ nonce1: "mismatch", nonce2: "unseen" });
    assert.equal(t.takeIdentityFailure(), null);
    await assert.rejects(t.send({ method: "POST", path: "/v1/prelogin", headers: [], body: null }), { message: "server_identity" });
    assert.equal(t.takeIdentityFailure(), "server_identity");
    assert.equal(t.takeIdentityFailure(), null);
    await assert.rejects(t.send({ method: "POST", path: "/v1/prelogin", headers: [], body: null }), { message: "server_unverified" });
    assert.equal(t.takeIdentityFailure(), "server_unverified");
  });
});

describe("transport abortAll (P6E-7: a lock ends the requests in flight)", () => {
  it("an exchange in flight fails with `transport` at once; later requests go through", async () => {
    let calls = 0;
    const t = makeTransport({
      apiBase: "https://vault.example.com",
      nonceHeader: "pvault-req-nonce",
      fetch: (url, init) => {
        calls++;
        if (String(url).endsWith("/v1/meta") || calls > 2) return Promise.resolve(new Response(new Uint8Array([1]), { status: 200 }));
        // A stuck HIBP range request: answers only when aborted.
        return new Promise((_, reject) => init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
      },
      verdict: async () => "ok",
      nonce: () => "n",
      now: () => 1_000,
    });
    const stuck = t.send({ method: "GET", path: "/v1/hibp/ranges", headers: [], body: null });
    await new Promise((r) => setImmediate(r));
    t.abortAll();
    await assert.rejects(stuck, { message: "transport" });
    assert.equal((await t.send({ method: "GET", path: "/v1/hibp/ranges", headers: [], body: null })).status, 200);
  });
});
