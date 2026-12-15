import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { IpGate, canonicalIp } from "../../src/background/ip-check.js";

describe("canonicalIp", () => {
  it("normalises IPv4 and IPv6 forms", () => {
    assert.equal(canonicalIp("100.64.0.10"), "100.64.0.10");
    assert.equal(canonicalIp("fd7a:115c:a1e0::a"), "fd7a:115c:a1e0:0:0:0:0:a");
    assert.equal(canonicalIp("[FD7A:115C:A1E0:0000:0000:0000:0000:000A]"), "fd7a:115c:a1e0:0:0:0:0:a");
    assert.equal(canonicalIp("::1"), "0:0:0:0:0:0:0:1");
    assert.equal(canonicalIp("::ffff:127.0.0.1"), "127.0.0.1");
    assert.equal(canonicalIp("::ffff:7f00:1"), "127.0.0.1");
    assert.equal(canonicalIp("fe80::1%eth0"), "fe80:0:0:0:0:0:0:1");
    assert.equal(canonicalIp("1::2:3.4.5.6"), "1:0:0:0:0:2:304:506");
  });
  it("refuses malformed addresses", () => {
    for (const bad of ["", "256.0.0.1", "1.2.3", "1.2.3.4.5", "01x.2.3.4", "1:::2", "1::2::3", "12345::1", "g::1", "1:2:3:4:5:6:7:8:9", "1:2:3:4:5:6:7"]) {
      assert.equal(canonicalIp(bad), null, bad);
    }
  });
});

const OWN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
const API = "https://vault.example.com";

function gate(onMismatch: (ip: string | undefined) => void = () => undefined) {
  return new IpGate({
    expectedIps: ["100.64.0.10", "fd7a:115c:a1e0::a"],
    ownOrigin: OWN,
    apiOrigin: API,
    nonceHeader: "pvault-req-nonce",
    onMismatch,
  });
}

function send(g: IpGate, requestId: string, nonce: string, initiator = OWN, url = `${API}/v1/meta`) {
  g.onSendHeaders({ requestId, url, initiator, headers: [["pvault-req-nonce", nonce]] });
}

function respond(g: IpGate, requestId: string, ip: string | undefined, initiator = OWN, url = `${API}/v1/meta`, fromCache = false) {
  g.onResponseStarted({ requestId, url, initiator, ip, fromCache });
}

describe("IpGate", () => {
  it("ok for an expected IPv4 or IPv6 (any spelling)", async () => {
    const g = gate();
    send(g, "1", "n1");
    respond(g, "1", "100.64.0.10");
    assert.equal(await g.verdict("n1", 50), "ok");
    send(g, "2", "n2");
    respond(g, "2", "fd7a:115c:a1e0:0:0:0:0:a");
    assert.equal(await g.verdict("n2", 50), "ok");
  });

  it("mismatch calls onMismatch, also for responses nobody waits for", async () => {
    const seen: Array<string | undefined> = [];
    const g = gate((ip) => seen.push(ip));
    send(g, "1", "n1");
    respond(g, "1", "203.0.113.9");
    assert.equal(await g.verdict("n1", 50), "mismatch");
    respond(g, "9", "198.51.100.1", OWN, `${API}/v1/sync`);
    assert.deepEqual(seen, ["203.0.113.9", "198.51.100.1"]);
  });

  it("the verdict can be awaited before the events arrive", async () => {
    const g = gate();
    const p = g.verdict("n1", 1000);
    send(g, "1", "n1");
    respond(g, "1", "100.64.0.10");
    assert.equal(await p, "ok");
  });

  it("unseen after the timeout, and one-shot", async () => {
    const g = gate();
    assert.equal(await g.verdict("never", 10), "unseen");
    send(g, "1", "n1");
    respond(g, "1", "100.64.0.10");
    assert.equal(await g.verdict("n1", 10), "ok");
    assert.equal(await g.verdict("n1", 10), "unseen");
  });

  it("no ip or a cached response is not ok, and doesn't lock", async () => {
    let mismatches = 0;
    const g = gate(() => mismatches++);
    send(g, "1", "n1");
    respond(g, "1", undefined);
    assert.equal(await g.verdict("n1", 10), "no_ip");
    send(g, "2", "n2");
    respond(g, "2", "100.64.0.10", OWN, `${API}/v1/meta`, true);
    assert.equal(await g.verdict("n2", 10), "no_ip");
    assert.equal(mismatches, 0);
  });

  it("errors settle as failed", async () => {
    const g = gate();
    send(g, "1", "n1");
    g.onError("1");
    assert.equal(await g.verdict("n1", 10), "failed");
  });

  it("ignores other initiators and other origins", async () => {
    let mismatches = 0;
    const g = gate(() => mismatches++);
    // A web page (the web viewer in a tab) talking to the same host is not ours.
    send(g, "1", "n1", "https://vault.example.com");
    respond(g, "1", "203.0.113.9", "https://vault.example.com");
    // Same initiator, other host (the dev API, or anything else).
    send(g, "2", "n2", OWN, "https://evil.example/v1/meta");
    respond(g, "2", "203.0.113.9", OWN, "https://evil.example/v1/meta");
    // A port on the same host is another origin.
    respond(g, "3", "203.0.113.9", OWN, "https://vault.example.com:8443/v1/meta");
    assert.equal(mismatches, 0);
    assert.equal(await g.verdict("n1", 10), "unseen");
    assert.equal(await g.verdict("n2", 10), "unseen");
  });

  it("refuses a bad expected-IP list", () => {
    assert.throws(() => new IpGate({ expectedIps: ["nope"], ownOrigin: OWN, apiOrigin: API, nonceHeader: "h", onMismatch: () => undefined }));
  });

  it("a pin needs an address, and no pin takes none", () => {
    assert.throws(() => new IpGate({ expectedIps: [], ownOrigin: OWN, apiOrigin: API, nonceHeader: "h", onMismatch: () => undefined }));
    assert.throws(() => new IpGate({ expectedIps: ["100.64.0.10"], pinned: false, ownOrigin: OWN, apiOrigin: API, nonceHeader: "h", onMismatch: () => undefined }));
  });

  it("without a pin there is no ip check: every verdict ok at once, nothing a mismatch (api.md §21.3)", async () => {
    let mismatches = 0;
    const g = new IpGate({ expectedIps: [], pinned: false, ownOrigin: OWN, apiOrigin: API, nonceHeader: "pvault-req-nonce", onMismatch: () => mismatches++ });
    assert.equal(g.pinned, false);
    send(g, "1", "n1");
    respond(g, "1", "203.0.113.9");
    assert.equal(await g.verdict("n1", 10_000), "ok");
    // No events at all (a socket handshake without a host permission): still ok, no wait.
    assert.equal(await g.verdict("n2", 10_000), "ok");
    send(g, "3", "n3");
    respond(g, "3", undefined);
    assert.equal(await g.verdict("n3", 10_000), "ok");
    assert.equal(mismatches, 0);
  });

  it("loopback for dev builds", () => {
    const g = new IpGate({ expectedIps: ["127.0.0.1", "::1"], ownOrigin: OWN, apiOrigin: "http://127.0.0.1:18443", nonceHeader: "h", onMismatch: () => undefined });
    assert.ok(g.isExpected("127.0.0.1"));
    assert.ok(g.isExpected("[::1]"));
    assert.ok(g.isExpected("::ffff:127.0.0.1"));
    assert.ok(!g.isExpected("127.0.0.2"));
    assert.ok(!g.isExpected(undefined));
  });
});

// D72, api.md §18.6: the paste socket's handshake carries its nonce in the URL (`?n=`), not a header.
describe("IpGate: WebSocket handshakes (D72)", () => {
  const WS = "wss://vault.example.com/v1/ws";
  const ws = (g: IpGate, id: string, nonce: string, url = `${WS}?n=${nonce}`, initiator = OWN) => g.onSendHeaders({ requestId: id, url, initiator, headers: [] });
  const done = (g: IpGate, id: string, ip: string | undefined, url = `${WS}?n=x`) => g.onCompleted({ requestId: id, url, initiator: OWN, ip, fromCache: false });

  it("maps the handshake to the nonce in the URL; ok for an expected IP", async () => {
    const g = gate();
    ws(g, "w1", "nonce0000000000001");
    respond(g, "w1", "100.64.0.10", OWN, `${WS}?n=nonce0000000000001`);
    assert.equal(await g.verdict("nonce0000000000001", 50), "ok");
  });

  it("a mismatch locks and alerts (onMismatch), as for fetch", async () => {
    const seen: Array<string | undefined> = [];
    const g = gate((ip) => seen.push(ip));
    ws(g, "w1", "nonce0000000000002");
    respond(g, "w1", "203.0.113.7", OWN, `${WS}?n=nonce0000000000002`);
    assert.equal(await g.verdict("nonce0000000000002", 50), "mismatch");
    assert.deepEqual(seen, ["203.0.113.7"]);
  });

  it("waits for onCompleted when onResponseStarted has no IP; no IP at all is no_ip (→ polling)", async () => {
    const g = gate();
    ws(g, "w1", "nonce0000000000003");
    respond(g, "w1", undefined, OWN, `${WS}?n=nonce0000000000003`);
    done(g, "w1", "fd7a:115c:a1e0::a");
    assert.equal(await g.verdict("nonce0000000000003", 50), "ok");
    ws(g, "w2", "nonce0000000000004");
    respond(g, "w2", undefined, OWN, `${WS}?n=nonce0000000000004`);
    done(g, "w2", undefined);
    assert.equal(await g.verdict("nonce0000000000004", 50), "no_ip");
    // Nothing reported at all: unseen after the wait.
    ws(g, "w3", "nonce0000000000005");
    assert.equal(await g.verdict("nonce0000000000005", 10), "unseen");
  });

  it("only the extension's own /v1/ws on the API host, one plain nonce parameter", async () => {
    const g = gate();
    ws(g, "a", "nonce0000000000006", "wss://evil.test/v1/ws?n=nonce0000000000006");
    ws(g, "b", "nonce0000000000007", `${WS}?n=nonce0000000000007`, "https://evil.test");
    ws(g, "c", "nonce0000000000008", `wss://vault.example.com/v1/other?n=nonce0000000000008`);
    ws(g, "d", "nonce0000000000009", `${WS}?n=nonce0000000000009&n=x`);
    ws(g, "e", "short", `${WS}?n=short`);
    for (const [id, n] of [["a", "6"], ["b", "7"], ["c", "8"], ["d", "9"]] as const) {
      respond(g, id, "100.64.0.10", OWN, `${WS}?n=x`);
      assert.equal(await g.verdict(`nonce000000000000${n}`, 10), "unseen", id);
    }
  });

  it("onCompleted leaves an already decided request alone", async () => {
    const seen: Array<string | undefined> = [];
    const g = gate((ip) => seen.push(ip));
    send(g, "1", "n1");
    respond(g, "1", "100.64.0.10");
    done(g, "1", "203.0.113.1", `${API}/v1/meta`);
    assert.equal(await g.verdict("n1", 50), "ok");
    assert.deepEqual(seen, []);
  });
});
