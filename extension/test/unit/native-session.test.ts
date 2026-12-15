// D65: the paired session (mutual authentication, requests, events) and the pairing attempt, against
// fake ports and real P-256 signatures (the vector keys).

import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, sign as nodeSign, verify as nodeVerify } from "node:crypto";
import { describe, it } from "node:test";
import type { NativePortLike } from "../../src/background/native-lock.js";
import { NativeSession, PairCooldownError, PairingAttempt, probe, type Link } from "../../src/background/native-session.js";
import { authDaemonMessage, authExtMessage, pairingCode, pairingCode2 } from "../../src/shared/nm-protocol.js";
import { VECTORS } from "./nm-vectors.js";

const b = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url"));
const u = (x: Uint8Array): string => Buffer.from(x).toString("base64url");
const priv = (k: "daemon" | "extension" | "unrelated") => createPrivateKey({ key: Buffer.from(VECTORS.keys[k].private_key_pkcs8, "base64url"), format: "der", type: "pkcs8" });
const DAEMON_KEY = b(VECTORS.keys.daemon.public_key);
const EXT_KEY = b(VECTORS.keys.extension.public_key);
const PAIRING_ID = b(VECTORS.auth.pairing_id);

// WebCrypto runs off-thread: give async handlers real time, not just a few ticks.
const flush = async (): Promise<void> => {
  await new Promise((r) => setTimeout(r, 40));
};

async function until(cond: () => boolean, ms = 3_000): Promise<void> {
  const end = Date.now() + ms;
  while (!cond()) {
    if (Date.now() > end) throw new Error("condition not met");
    await new Promise((r) => setTimeout(r, 5));
  }
}

class FakePort implements NativePortLike {
  posted: Array<Record<string, unknown>> = [];
  private msg: Array<(m: unknown) => void> = [];
  private disc: Array<(e: string | undefined) => void> = [];
  disconnected = false;
  post(m: unknown): void {
    this.posted.push(m as Record<string, unknown>);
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
  emit(m: unknown): void {
    for (const f of this.msg) f(m);
  }
  drop(error?: string): void {
    for (const f of this.disc) f(error);
  }
  last(): Record<string, unknown> {
    return this.posted.at(-1)!;
  }
}

function sessionSetup() {
  const ports: FakePort[] = [];
  const states: boolean[] = [];
  const alerts: string[] = [];
  const retries: number[] = [];
  const links: Link[] = [];
  let notRecognised = 0;
  const timers: Array<{ fn: () => void; ms: number; cleared: boolean }> = [];
  const s = new NativeSession({
    connect: () => {
      const p = new FakePort();
      ports.push(p);
      return p;
    },
    sign: async (m) => new Uint8Array(nodeSign("sha256", m, { key: priv("extension"), dsaEncoding: "ieee-p1363" })),
    verify: async (k, m, sig) => {
      const key = await crypto.subtle.importKey("raw", new Uint8Array(k), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(sig), new Uint8Array(m));
    },
    random: (n) => crypto.getRandomValues(new Uint8Array(n)),
    onDaemonState: (v) => states.push(v),
    onNotRecognised: () => notRecognised++,
    onAlert: (c) => alerts.push(c),
    onLink: (l) => links.push(l),
    scheduleRetry: (ms) => retries.push(ms),
    cancelRetry: () => undefined,
    setTimer: (fn, ms) => {
      const t = { fn, ms, cleared: false };
      timers.push(t);
      return t;
    },
    clearTimer: (t) => {
      (t as { cleared: boolean }).cleared = true;
    },
  });
  return { s, ports, states, alerts, retries, links, notRecognised: () => notRecognised, timers };
}

/** Plays the daemon up to `authenticated` (with `signer` for daemon_sig). */
async function authenticate(port: FakePort, opts: { signer?: "daemon" | "unrelated"; state?: string } = {}): Promise<void> {
  const hello = port.posted[0]!;
  assert.deepEqual(hello, { type: "hello", id: 1, protocol: 2 });
  port.emit({ type: "welcome", id: 1, protocol: 2, host_version: "t", state: "unlocked", daemon_key: u(DAEMON_KEY) });
  await until(() => port.last()["type"] === "auth_begin");
  const begin = port.last();
  assert.equal(begin["type"], "auth_begin");
  assert.equal(begin["pairing_id"], u(PAIRING_ID));
  const extNonce = b(begin["ext_nonce"] as string);
  assert.equal(extNonce.length, 32);
  const daemonNonce = crypto.getRandomValues(new Uint8Array(32));
  const sig = nodeSign("sha256", authDaemonMessage(PAIRING_ID, extNonce, daemonNonce), { key: priv(opts.signer ?? "daemon"), dsaEncoding: "ieee-p1363" });
  port.emit({ type: "auth_challenge", id: begin["id"], daemon_nonce: u(daemonNonce), daemon_sig: u(sig) });
  if ((opts.signer ?? "daemon") !== "daemon") {
    await until(() => port.disconnected);
    await flush();
    return;
  }
  await until(() => port.last()["type"] === "auth_finish");
  const fin = port.last();
  assert.equal(fin["type"], "auth_finish");
  // The extension's signature verifies under its public key, over the brief's byte string.
  const extPub = createPublicKey(priv("extension"));
  assert.ok(nodeVerify("sha256", authExtMessage(PAIRING_ID, extNonce, daemonNonce), { key: extPub, dsaEncoding: "ieee-p1363" }, b(fin["ext_sig"] as string)));
  port.emit({ type: "authenticated", id: fin["id"], state: opts.state ?? "unlocked" });
  await flush();
}

const PAIRING = { pairingId: PAIRING_ID, daemonKey: DAEMON_KEY, label: "Edge on Linux" };

describe("paired native session (D65)", () => {
  it("design v3 open_app: {type, id} only, ok resolves; busy / unsupported reject with their codes", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    await authenticate(p);
    const a = t.s.openApp();
    assert.deepEqual(Object.keys(p.last()).sort(), ["id", "type"]);
    assert.equal(p.last()["type"], "open_app");
    p.emit({ type: "ok", id: p.last()["id"] });
    await a;
    const b2 = t.s.openApp();
    p.emit({ type: "error", id: p.last()["id"], code: "busy", message: "busy" });
    await assert.rejects(b2, /busy/);
    const c = t.s.openApp();
    p.emit({ type: "error", id: p.last()["id"], code: "unsupported", message: "no tray" });
    await assert.rejects(c, /unsupported/);
  });

  it("open_app before authentication is refused locally (not_authenticated), nothing sent", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    await assert.rejects(t.s.openApp(), /not_authenticated/);
    assert.ok(!t.ports[0]!.posted.some((m) => m["type"] === "open_app"));
  });

  it("mutual authentication, then the daemon's state drives unlocked", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    await authenticate(t.ports[0]!);
    assert.equal(t.s.link, "authenticated");
    assert.equal(t.s.daemonUnlocked, true);
    assert.deepEqual(t.states, [true]);
    t.ports[0]!.emit({ type: "event", event: "locked", reason: "screen_locked" });
    t.ports[0]!.emit({ type: "event", event: "unlocked" });
    await flush();
    assert.deepEqual(t.states, [true, false, true]);
  });

  it("a daemon signature by another key: alert, connection dropped, nothing else sent, no retry", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    await authenticate(t.ports[0]!, { signer: "unrelated" });
    const p = t.ports[0]!;
    assert.deepEqual(p.posted.map((m) => m["type"]), ["hello", "auth_begin"]);
    assert.ok(p.disconnected);
    assert.deepEqual(t.alerts, ["daemon_key_mismatch"]);
    assert.equal(t.s.link, "refused");
    assert.deepEqual(t.retries, []);
    assert.deepEqual(t.states, []);
    // Requests are refused; a timer retry doesn't reconnect.
    await assert.rejects(t.s.request("match", { url: "https://a.test/", top_url: null }), /not_authenticated/);
    t.s.retry();
    assert.equal(t.ports.length, 1);
  });

  it("not_paired at auth_begin (unauthenticated): not_recognised, nothing forgotten, no retry until the owner acts", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    p.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await flush();
    p.emit({ type: "error", id: p.last()["id"], code: "not_paired", message: "x" });
    await flush();
    assert.equal(t.notRecognised(), 1);
    assert.equal(t.s.link, "not_recognised");
    assert.ok(p.disconnected);
    t.s.retry();
    assert.equal(t.ports.length, 1, "no automatic retry");
    t.s.retryAfterRefusal();
    assert.equal(t.ports.length, 2, "the owner's explicit unlock tries again");
  });

  it("events before authentication: only `locked` counts", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    p.emit({ type: "event", event: "unlocked" });
    p.emit({ type: "event", event: "pairing_removed" });
    await flush();
    assert.deepEqual(t.states, []);
    assert.equal(t.notRecognised(), 0);
    assert.equal(t.s.link, "connecting");
  });

  it("a v1-only host: outdated, retried rarely", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    t.ports[0]!.emit({ type: "welcome", id: 1, protocol: 1, state: "unlocked" });
    await flush();
    assert.equal(t.s.link, "outdated");
    assert.ok(t.ports[0]!.disconnected);
    assert.ok(t.retries[0]! >= 1_800_000);
  });

  it("requests: ids, results, errors, timeouts; disconnect fails them and locks", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    await authenticate(p);
    const a = t.s.request("match", { url: "https://a.test/", top_url: null });
    const req = p.last();
    assert.equal(req["type"], "match");
    assert.equal(req["url"], "https://a.test/");
    p.emit({ type: "result", id: req["id"], result: { matches: [], siblings: [], context_warning: null } });
    assert.deepEqual(await a, { matches: [], siblings: [], context_warning: null });

    const c = t.s.request("copy_value", { vault_id: "v", item_id: "i", field: "password", url: "https://b.test/", top_url: null });
    p.emit({ type: "error", id: p.last()["id"], code: "origin_mismatch", message: "no" });
    await assert.rejects(c, /origin_mismatch/);

    const l = t.s.request("fill_values", {});
    p.emit({ type: "error", id: p.last()["id"], code: "locked", message: "locked" });
    await assert.rejects(l, /locked/);
    assert.equal(t.s.daemonUnlocked, false);

    p.emit({ type: "event", event: "unlocked" });
    await flush();
    const slow = t.s.request("search", { query: "x" }, 1_000);
    const timer = t.timers.find((x) => x.ms === 1_000 && !x.cleared)!;
    timer.fn();
    await assert.rejects(slow, /timeout/);

    const pending = t.s.request("search", { query: "y" });
    p.drop();
    await assert.rejects(pending, /daemon_unavailable/);
    assert.equal(t.states.at(-1), false);
    assert.equal(t.s.link, "offline");
    assert.ok(t.retries.length > 0);
  });

  it("theme: `status` carries {state, theme}; `set_theme` is {type, id, theme} → {type, id, changed}", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    await authenticate(p);
    const st = t.s.request("status", {});
    const sreq = p.last();
    assert.deepEqual(sreq, { type: "status", id: sreq["id"] });
    p.emit({ type: "status", id: sreq["id"], state: "unlocked", theme: "signal" });
    assert.deepEqual(await st, { state: "unlocked", theme: "signal" });

    const set = t.s.request("set_theme", { theme: "signal" });
    const req = p.last();
    assert.deepEqual(req, { type: "set_theme", id: req["id"], theme: "signal" });
    p.emit({ type: "set_theme", id: req["id"], changed: true });
    assert.deepEqual(await set, { changed: true });

    const bad = t.s.request("set_theme", { theme: "dark" });
    p.emit({ type: "error", id: p.last()["id"], code: "unknown_value", message: "no" });
    await assert.rejects(bad, /unknown_value/);
    const locked = t.s.request("set_theme", { theme: "graphite" });
    p.emit({ type: "error", id: p.last()["id"], code: "locked", message: "locked" });
    await assert.rejects(locked, /locked/);
  });

  it("pairing_removed after authentication: not_recognised (nothing forgotten), locked, no reconnect until the owner acts", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    await authenticate(p);
    p.emit({ type: "event", event: "pairing_removed" });
    await flush();
    assert.equal(t.notRecognised(), 1);
    assert.equal(t.s.link, "not_recognised");
    assert.ok(p.disconnected);
    assert.equal(t.states.at(-1), false);
    t.s.retry();
    assert.equal(t.ports.length, 1, "stopped: no reconnect");
  });

  it("daemon_unavailable: reconnects and authenticates again (fresh nonce)", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    await authenticate(t.ports[0]!);
    t.ports[0]!.emit({ type: "event", event: "daemon_unavailable" });
    await flush();
    assert.equal(t.states.at(-1), false);
    t.s.retry();
    assert.equal(t.ports.length, 2);
    await authenticate(t.ports[1]!);
    assert.equal(t.s.daemonUnlocked, true);
  });
});

async function webVerify(k: Uint8Array, m: Uint8Array, sig: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(k), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(sig), new Uint8Array(m));
}

function pairingSetup(label = "Edge on Linux") {
  const ports: FakePort[] = [];
  const alerts: string[] = [];
  const timers: Array<{ fn: () => void }> = [];
  const a = new PairingAttempt(
    {
      connect: () => {
        const p = new FakePort();
        ports.push(p);
        return p;
      },
      newKey: async () => EXT_KEY,
      verify: webVerify,
      // The v2.1 vector's ext_nonce, so the code is the vector's.
      random: (n) => (n === 32 ? b(VECTORS.pairing_v21.ext_nonce) : new Uint8Array(n)),
      onAlert: (c) => alerts.push(c),
      setTimer: (fn) => {
        const t = { fn };
        timers.push(t);
        return t;
      },
      clearTimer: () => undefined,
    },
    label,
  );
  return { a, port: ports[0]!, timers, alerts };
}

async function toPending(port: FakePort): Promise<void> {
  assert.deepEqual(port.posted[0], { type: "hello", id: 1, protocol: 2 });
  port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
  await flush();
  // v2.1: the commitment to ext_nonce, not ext_nonce itself.
  assert.deepEqual(port.last(), VECTORS.messages["pair_begin"]);
  port.emit(VECTORS.messages["pair_pending"]);
  await flush();
  // The reveal goes out before the code is shown.
  assert.deepEqual(port.last(), VECTORS.messages["pair_reveal"]);
  port.emit(VECTORS.messages["pair_reveal_ok"]);
  await flush();
}

describe("pairing attempt (D65)", () => {
  it("v2.1: commit, reveal, the code both sides compute, then a signed `paired`", async () => {
    const { a, port, alerts } = pairingSetup();
    await toPending(port);
    // The vector's pair_pending has its own pairing_id/nonce with the vector keys: same code.
    const v = VECTORS.pairing_v21;
    assert.equal(await a.code, v.code);
    assert.equal(await a.code, await pairingCode(EXT_KEY, DAEMON_KEY, b(v.pairing_id), b(v.daemon_nonce), b(v.ext_nonce)));
    port.emit(VECTORS.messages["paired"]);
    // v2.2: provisional; nothing until the owner types code 2 and the daemon confirms.
    await a.verified;
    let settled = false;
    void a.done.then(() => (settled = true));
    await flush();
    assert.equal(settled, false);
    assert.ok(!port.disconnected);
    const v2 = VECTORS.pairing_v22;
    assert.equal(v2.code2, await pairingCode2(EXT_KEY, DAEMON_KEY, b(v.pairing_id), b(v.daemon_nonce), b(v.ext_nonce)));
    // Typed with the look-alikes and case the daemon forgives.
    const typed = ` ${v2.code2.slice(0, 3).toLowerCase()}-${v2.code2.slice(3).replace(/0/g, "o").replace(/1/g, "l")} `;
    const confirmed = a.confirm(typed);
    await flush();
    assert.deepEqual(port.last(), VECTORS.messages["pair_confirm"]);
    assert.equal(settled, false, "pinned only after the daemon's ok");
    port.emit(VECTORS.messages["pair_confirm_ok"]);
    const r = await confirmed;
    assert.equal(u(r.pairingId), VECTORS.pairing.pairing_id);
    assert.equal(u(r.daemonKey), VECTORS.keys.daemon.public_key);
    assert.deepEqual(await a.done, r);
    assert.ok(port.disconnected);
    assert.deepEqual(alerts, []);
  });

  it("v2.2: a wrong code 2 abandons on both sides (pair_abort), one try only; nothing pinned", async () => {
    const { a, port } = pairingSetup();
    await toPending(port);
    port.emit(VECTORS.messages["paired"]);
    await a.verified;
    await assert.rejects(a.confirm(VECTORS.pairing_v21.code), /pair_code_mismatch/, "code 1 is not code 2");
    assert.deepEqual(port.last(), VECTORS.messages["pair_abort"]);
    assert.ok(port.disconnected);
    await assert.rejects(a.done, /pair_code_mismatch/);
    await assert.rejects(a.confirm(VECTORS.pairing_v22.code2), /no_pairing/, "no second try");
  });

  it("v2.2: the daemon refuses the confirm (owner cancelled its prompt, or its timeout); cancel after paired aborts", async () => {
    const x = pairingSetup();
    await toPending(x.port);
    x.port.emit(VECTORS.messages["paired"]);
    await x.a.verified;
    const c = x.a.confirm(VECTORS.pairing_v22.code2);
    await flush();
    x.port.emit({ type: "error", id: 4, code: "pair_refused", message: "x", details: { reason: "denied" } });
    await assert.rejects(c, /pair_refused_denied/);
    const y = pairingSetup();
    await toPending(y.port);
    y.port.emit(VECTORS.messages["paired"]);
    await y.a.verified;
    y.a.cancel();
    assert.deepEqual(y.port.last(), VECTORS.messages["pair_abort"]);
    await assert.rejects(y.a.done, /pair_cancelled/);
    // Our own timer for code 2: abort, timeout.
    const z = pairingSetup();
    await toPending(z.port);
    z.port.emit(VECTORS.messages["paired"]);
    await z.a.verified;
    z.timers.at(-1)!.fn();
    assert.deepEqual(z.port.last(), VECTORS.messages["pair_abort"]);
    await assert.rejects(z.a.done, /pair_refused_timeout/);
  });

  it("v2.1: no code before the reveal is sent", async () => {
    const { a, port } = pairingSetup();
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await flush();
    let shown = false;
    void a.code.then(() => (shown = true));
    await flush();
    assert.equal(shown, false);
    assert.ok(!port.posted.some((m) => m["type"] === "pair_reveal"));
  });

  it("v2.1: an unsigned `paired` is refused, nothing pinned, alert", async () => {
    const { a, port, alerts } = pairingSetup();
    await toPending(port);
    port.emit({ type: "paired", id: 2, pairing_id: VECTORS.pairing_v21.pairing_id });
    await assert.rejects(a.done, /pair_unverified/);
    assert.deepEqual(alerts, ["pair_unverified"]);
    assert.ok(port.disconnected);
  });

  it("v2.1: a `paired` signed by another key (or over other bytes) is refused", async () => {
    const { a, port, alerts } = pairingSetup();
    await toPending(port);
    port.emit({ ...VECTORS.messages["paired"], daemon_sig: VECTORS.pairing_v21.daemon_sig_by_unrelated_key });
    await assert.rejects(a.done, /pair_unverified/);
    assert.deepEqual(alerts, ["pair_unverified"]);
    const y = pairingSetup();
    await toPending(y.port);
    // The auth-challenge signature by the right key is not a `paired` signature (labels differ).
    y.port.emit({ ...VECTORS.messages["paired"], daemon_sig: VECTORS.auth.daemon_sig });
    await assert.rejects(y.a.done, /pair_unverified/);
  });

  it("v2.1: `bad_reveal` refusal (on the pair_begin id)", async () => {
    const { a, port } = pairingSetup();
    await toPending(port);
    port.emit(VECTORS.messages["pair_refused_bad_reveal"]);
    await assert.rejects(a.done, /pair_refused_bad_reveal/);
  });

  it("v2.1: `bad_reveal` on the reveal itself, then on the pair_begin id (the daemon sends both)", async () => {
    const { a, port } = pairingSetup();
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await flush();
    port.emit(VECTORS.messages["pair_pending"]);
    await flush();
    assert.equal(port.last()["type"], "pair_reveal");
    port.emit({ ...VECTORS.messages["pair_refused_bad_reveal"], id: 3 });
    port.emit(VECTORS.messages["pair_refused_bad_reveal"]);
    await assert.rejects(a.done, /pair_refused_bad_reveal/);
    assert.ok(port.disconnected);
  });

  for (const reason of ["denied", "wrong_code", "no_touch", "timeout", "locked"]) {
    it(`refused: ${reason}`, async () => {
      const { a, port } = pairingSetup();
      await toPending(port);
      port.emit({ type: "error", id: 2, code: "pair_refused", message: "x", details: { reason } });
      await assert.rejects(a.done, new RegExp(`pair_refused_${reason}`));
    });
  }

  it("the pairing cool-down answers pair_begin at once: the attempt ends, no code, no reveal, no retry", async () => {
    for (const retry of [300, null]) {
      const { a, port, timers } = pairingSetup();
      port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
      await flush();
      assert.equal(port.last()["type"], "pair_begin");
      const details = retry === null ? { reason: "cooldown" } : { reason: "cooldown", retry_after_s: retry };
      port.emit({ type: "error", id: 2, code: "pair_refused", message: "x", details });
      await assert.rejects(a.code, /pair_refused_cooldown/);
      const e = await a.done.then(
        () => null,
        (x: unknown) => x,
      );
      assert.ok(e instanceof PairCooldownError && e.code === "pair_refused_cooldown" && e.retryAfterS === retry);
      assert.ok(port.disconnected);
      const sent = port.posted.map((x) => x["type"]);
      assert.deepEqual(sent, ["hello", "pair_begin"], "no pair_reveal, nothing else");
      // A late pair_pending on the closed attempt changes nothing.
      port.emit(VECTORS.messages["pair_pending"]);
      await flush();
      assert.deepEqual(port.posted.map((x) => x["type"]), ["hello", "pair_begin"]);
      for (const t of timers) t.fn();
      await flush();
      assert.deepEqual(port.posted.map((x) => x["type"]), ["hello", "pair_begin"]);
    }
  });

  it("daemon locked at pair_begin", async () => {
    const { a, port } = pairingSetup();
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "locked", daemon_key: u(DAEMON_KEY) });
    await flush();
    port.emit({ type: "error", id: 2, code: "locked", message: "x" });
    await assert.rejects(a.code, /pair_refused_locked/);
    await assert.rejects(a.done, /pair_refused_locked/);
  });

  it("`paired` for another pairing id is refused", async () => {
    const { a, port } = pairingSetup();
    await toPending(port);
    port.emit({ ...VECTORS.messages["paired"], pairing_id: u(new Uint8Array(16)) });
    await assert.rejects(a.done, /pair_mismatch/);
  });

  it("v1 host: desktop_outdated; host gone: no_desktop_app; our own timeout", async () => {
    const x = pairingSetup();
    x.port.emit({ type: "welcome", id: 1, protocol: 1, state: "locked" });
    await assert.rejects(x.a.done, /desktop_outdated/);
    const y = pairingSetup();
    y.port.drop("Specified native messaging host not found.");
    await assert.rejects(y.a.done, /no_desktop_app/);
    const z = pairingSetup();
    await toPending(z.port);
    z.timers[0]!.fn();
    await assert.rejects(z.a.done, /pair_refused_timeout/);
  });
});

describe("probe", () => {
  const run = (answer: unknown | null, drop?: string) => {
    let port: FakePort | null = null;
    const r = probe(
      () => (port = new FakePort()),
      () => 0,
      () => undefined,
    );
    if (drop !== undefined) port!.drop(drop);
    else port!.emit(answer);
    return r;
  };
  it("v2 / outdated / none", async () => {
    assert.equal(await run(VECTORS.messages["welcome"]), "v2");
    assert.equal(await run({ type: "welcome", id: 1, protocol: 1, state: "locked" }), "outdated");
    assert.equal(await run({ type: "error", id: 1, code: "version_mismatch", message: "x" }), "outdated");
    assert.equal(await run(null, "Specified native messaging host not found."), "none");
  });
});

describe("no daemon behind the host (welcome {daemon_key: null})", () => {
  const DOWN = { type: "welcome", id: 1, protocol: 2, host_version: "t", state: "daemon_unavailable", daemon_key: null };

  it("the session drops the port, says not_running, backs off and retries; then authenticates", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p0 = t.ports[0]!;
    p0.emit(DOWN);
    await flush();
    assert.ok(p0.disconnected, "the port the host kept open is dropped");
    assert.equal(t.s.link, "not_running");
    assert.deepEqual(p0.posted.map((m) => m["type"]), ["hello"], "nothing sent after the welcome");
    assert.equal(t.retries.length, 1, "a retry is scheduled");
    // A waiter is told why at once (the popup: "Start the desktop app"), not after its timeout.
    const w = t.s.whenAuthenticated(8_000);
    t.timers.at(-1)!.fn();
    await assert.rejects(w, /desktop_not_running/);
    // The retry fires: down again → a longer backoff; a waiter gets the answer without its timer.
    t.s.retry();
    const w2 = t.s.whenAuthenticated(8_000);
    t.ports[1]!.emit(DOWN);
    await assert.rejects(w2, /desktop_not_running/);
    await flush();
    assert.equal(t.retries.length, 2);
    assert.ok(t.retries[1]! >= t.retries[0]!, "backoff grows");
    // The desktop app started: the next retry authenticates.
    t.s.retry();
    await authenticate(t.ports[2]!);
    assert.equal(t.s.link, "authenticated");
    assert.equal(t.s.daemonUnlocked, true);
  });

  it("parses: a v2 welcome without a daemon key is daemon-unavailable, not unknown", async () => {
    const { parseHostMessage } = await import("../../src/shared/nm-protocol.js");
    const m = parseHostMessage(DOWN);
    assert.equal(m.kind, "welcome");
    assert.equal(m.kind === "welcome" && m.daemonUnavailable, true);
    const up = parseHostMessage({ ...DOWN, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    assert.equal(up.kind === "welcome" && up.daemonUnavailable, false);
    assert.equal(parseHostMessage({ ...DOWN, daemon_key: "AAAA" }).kind, "other", "a malformed key is still refused");
  });

  it("pairing: 'Start the desktop app' at once, not after the 3-minute wait", async () => {
    const { a, port, timers } = pairingSetup();
    port.emit(DOWN);
    await assert.rejects(a.done, /desktop_not_running/);
    assert.ok(port.disconnected);
    assert.equal(port.posted.length, 1, "no pair_begin");
    assert.equal(timers.length, 1);
  });

  it("probe: not_running", async () => {
    let port: FakePort | null = null;
    const r = probe(
      () => (port = new FakePort()),
      () => 0,
      () => undefined,
    );
    port!.emit(DOWN);
    assert.equal(await r, "not_running");
  });
});

// Review D65C: the reviewer's proofs, turned into regression tests (docs/spec/review/d65-pairing-c.md,
// Resolution).
describe("D65C review", () => {
  it("D65C-2: a forged `pairing_removed` from the relay after authentication forgets nothing: not_recognised, the owner chooses", async () => {
    const t = sessionSetup();
    t.s.start(PAIRING);
    const p = t.ports[0]!;
    // The relay passes the real handshake through unchanged…
    await authenticate(p);
    assert.equal(t.s.link, "authenticated");
    // …then injects one unsigned event of its own.
    p.emit({ type: "event", event: "pairing_removed" });
    await flush();
    // Fixed: no forget on the host's word (index.ts forgets only on the owner's "Forget this pairing").
    assert.equal(t.notRecognised(), 1, "the popup asks the owner");
    assert.equal(t.s.link, "not_recognised");
    assert.equal(t.s.daemonUnlocked, false);
  });

  it("D65C-3: a fake host with its own key can't complete a first pairing without the code 2 it never displayed", async () => {
    const { a, port, alerts } = pairingSetup();
    const fakeKey = b(VECTORS.keys.unrelated.public_key);
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(fakeKey) });
    await until(() => port.last()["type"] === "pair_begin");
    const pid = crypto.getRandomValues(new Uint8Array(16));
    const dn = crypto.getRandomValues(new Uint8Array(32));
    port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(dn) });
    await until(() => port.last()["type"] === "pair_reveal");
    const en = b(port.last()["ext_nonce"] as string);
    const { pairedMessage } = await import("../../src/shared/nm-protocol.js");
    const sig = nodeSign("sha256", pairedMessage(EXT_KEY, fakeKey, pid, dn, en), { key: priv("unrelated"), dsaEncoding: "ieee-p1363" });
    // No prompt anywhere, no code typed: `paired` straight away.
    port.emit({ type: "paired", id: 2, pairing_id: u(pid), daemon_sig: u(sig) });
    await a.verified;
    // Fixed (v2.2): provisional only; nothing resolves without code 2.
    let pinned = false;
    void a.done.then(() => (pinned = true)).catch(() => undefined);
    await flush();
    assert.equal(pinned, false);
    assert.ok(!port.posted.some((m) => m["type"] === "pair_confirm"));
    // The owner saw no window, so anything typed is a guess (here: the code shown on the page).
    await assert.rejects(a.confirm(await a.code.catch(() => "S6WMNB")), /pair_code_mismatch|no_pairing/);
    await assert.rejects(a.done, /pair_code_mismatch/);
    assert.equal(pinned, false);
    assert.equal(port.last()["type"], "pair_abort");
    assert.deepEqual(alerts, []);
  });
});

// Review D65D: the reviewer's proofs, turned into regression tests (docs/spec/review/d65-pairing-d.md,
// Resolution).
describe("D65D review", () => {
  it("D65D-1 (proof): the fake host knows code 2 after the reveal, but the only text it could have the real window show is one of the 16 fixed labels", async () => {
    const { isPairLabel, pairingLabelFor } = await import("../../src/shared/nm-protocol.js");
    const { a, port } = pairingSetup();
    const fakeKey = b(VECTORS.keys.unrelated.public_key);
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(fakeKey) });
    await until(() => port.last()["type"] === "pair_begin");
    // The extension's own pair_begin carries a fixed-set label.
    assert.ok(isPairLabel(port.last()["label"]));
    const pid = crypto.getRandomValues(new Uint8Array(16));
    const dn = crypto.getRandomValues(new Uint8Array(32));
    port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(dn) });
    await until(() => port.last()["type"] === "pair_reveal");
    const en = b(port.last()["ext_nonce"] as string);
    // Everything the extension will expect is now known to the host (inherent)…
    const fakeCode2 = await pairingCode2(EXT_KEY, fakeKey, pid, dn, en);
    // …but the real daemon refuses a pair_begin whose label carries it (nm_paired.rs
    // d65d_1_label_carries_fake_code2), and the extension never sends such a label.
    assert.equal(isPairLabel(`Code for your browser: ${fakeCode2}`), false);
    assert.equal(isPairLabel(fakeCode2), false);
    for (const l of VECTORS.pair_labels.valid) assert.equal(isPairLabel(l), true, l);
    for (const l of VECTORS.pair_labels.invalid) assert.equal(isPairLabel(l), false, JSON.stringify(l));
    assert.equal(VECTORS.pair_labels.valid.length, 20);
    const uas: Array<[string, string[] | null, boolean, string]> = [
      ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", ["Google Chrome", "Chromium", "Not=A?Brand"], false, "Chrome on Linux"],
      ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36 Edg/140.0.0.0", ["Microsoft Edge", "Chromium"], false, "Edge on Windows"],
      ["Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", ["Brave", "Chromium"], true, "Brave on macOS"],
      ["Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36", ["Chromium", "Not=A?Brand"], false, "Chromium on ChromeOS"],
      ["Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/140.0.0.0 Safari/537.36", null, false, "Chrome on Linux"],
      ["Mozilla/5.0 (FreeBSD; something else)", [], false, "Chromium on Linux"],
    ];
    for (const [ua, brands, brave, want] of uas) {
      const l = pairingLabelFor(ua, brands, brave);
      assert.equal(l, want, ua);
      assert.ok(isPairLabel(l));
    }
    a.cancel();
    await assert.rejects(a.done, /pair_cancelled/);
  });

  it("D65D-2: once pair_confirm is sent, neither the timer nor a cancel sends pair_abort; a cancel ends it unpinned on the daemon's answer", async () => {
    for (const how of ["timer", "cancel"] as const) {
      const { a, port, timers } = pairingSetup();
      await toPending(port);
      port.emit(VECTORS.messages["paired"]);
      await a.verified;
      const confirmed = a.confirm(VECTORS.pairing_v22.code2);
      await flush();
      assert.equal(port.last()["type"], "pair_confirm");
      if (how === "timer") {
        // Every timer the attempt ever set (the decision timers and the confirm wait) fires.
        for (const t of timers) t.fn();
        await assert.rejects(confirmed, /pair_refused_timeout/);
      } else {
        a.cancel();
        await flush();
        assert.equal(port.disconnected, false, "waits for the daemon's answer");
        port.emit(VECTORS.messages["pair_confirm_ok"]);
        await assert.rejects(confirmed, /pair_cancelled/);
      }
      assert.ok(!port.posted.some((m) => m["type"] === "pair_abort"), how);
      assert.ok(port.disconnected);
    }
  });

  it("D65D-2: before pair_confirm a cancel still aborts the provisional pairing", async () => {
    const { a, port } = pairingSetup();
    await toPending(port);
    port.emit(VECTORS.messages["paired"]);
    await a.verified;
    a.cancel();
    await assert.rejects(a.done, /pair_cancelled/);
    assert.equal(port.last()["type"], "pair_abort");
  });
});
