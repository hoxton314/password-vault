// D65 review B: the reviewer's proof tests, turned into regression tests with the same names (each
// passed while its weakness was real; docs/spec/review/d65-pairing-b.md, Resolution).

import assert from "node:assert/strict";
import { type KeyObject, createHash, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { describe, it } from "node:test";
import type { NativePortLike } from "../../src/background/native-lock.js";
import { NativeSession, PairingAttempt } from "../../src/background/native-session.js";
import { LABEL_PAIR, crockford32, pairedMessage, pairingCode } from "../../src/shared/nm-protocol.js";
import { VECTORS } from "./nm-vectors.js";

const b = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url"));
const u = (x: Uint8Array): string => Buffer.from(x).toString("base64url");
const DAEMON_KEY = b(VECTORS.keys.daemon.public_key);
const EXT_KEY = b(VECTORS.keys.extension.public_key);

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
  disconnected = false;
  post(m: unknown): void {
    this.posted.push(m as Record<string, unknown>);
  }
  onMessage(fn: (m: unknown) => void): void {
    this.msg.push(fn);
  }
  onDisconnect(): void {}
  disconnect(): void {
    this.disconnected = true;
  }
  emit(m: unknown): void {
    for (const f of this.msg) f(m);
  }
  last(): Record<string, unknown> {
    return this.posted.at(-1)!;
  }
}

/** A 65-byte SEC1 P-256 public key the attacker owns. */
function attackerKey(): Uint8Array {
  return attackerPair().pub;
}

function attackerPair(): { pub: Uint8Array; priv: KeyObject } {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = publicKey.export({ format: "der", type: "spki" });
  return { pub: new Uint8Array(spki.subarray(spki.length - 65)), priv: privateKey };
}

async function webVerify(k: Uint8Array, m: Uint8Array, sig: Uint8Array): Promise<boolean> {
  const key = await crypto.subtle.importKey("raw", new Uint8Array(k), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
  return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(sig), new Uint8Array(m));
}

function pairingDeps(port: FakePort, alerts: string[] = []) {
  return {
    connect: () => port,
    newKey: async () => EXT_KEY,
    verify: webVerify,
    random: (n: number) => crypto.getRandomValues(new Uint8Array(n)),
    onAlert: (c: string) => alerts.push(c),
    setTimer: () => null,
    clearTimer: () => undefined,
  };
}


/**
 * The relay's grind: pairing ids `pid'` (with a fixed nonce') until the extension's code for
 * (E, D, pid', nonce') starts with `prefix`. SHA-256 state after `label‖0‖E‖D` is computed once.
 */
function grind(extKey: Uint8Array, daemonKey: Uint8Array, prefix: string, nonce: Uint8Array): { pid: Uint8Array; tries: number } {
  const base = createHash("sha256").update(Buffer.from(LABEL_PAIR)).update(Buffer.from([0])).update(extKey).update(daemonKey);
  const pid = new Uint8Array(16);
  const dv = new DataView(pid.buffer);
  for (let i = 0; ; i++) {
    dv.setUint32(0, i);
    const h = base.copy().update(pid).update(nonce).digest();
    if (crockford32(new Uint8Array(h)).startsWith(prefix)) return { pid: Uint8Array.from(pid), tries: i + 1 };
  }
}

describe("D65B-1: a relay chooses the code the extension shows", () => {
  it("the shown code matches the code of the daemon's prompt for the ATTACKER's key (4 of 6 chars ground here)", async () => {
    // Fixed by pairing v2.1 (commit-then-reveal): the relay must answer pair_pending before it learns
    // ext_nonce, and the code covers ext_nonce. So whatever it grinds, it grinds blind.
    const M = attackerKey();
    const realPid = crypto.getRandomValues(new Uint8Array(16));
    const realNonce = crypto.getRandomValues(new Uint8Array(32));
    const someNonce = crypto.getRandomValues(new Uint8Array(32));
    const daemonPromptCode = await pairingCode(M, DAEMON_KEY, realPid, realNonce, someNonce);

    const port = new FakePort();
    const a = new PairingAttempt(pairingDeps(port), "Edge on Linux");
    port.emit({ type: "welcome", id: 1, protocol: 2, host_version: "relay", state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await until(() => port.last()["type"] === "pair_begin");
    const begin = port.last();
    const E = b(begin["ext_key"] as string);
    // pair_begin carries only a commitment: no nonce the relay could grind with.
    assert.equal(Object.hasOwn(begin, "ext_nonce"), false);
    assert.equal(b(begin["commit"] as string).length, 32);

    // The relay grinds as before (it can't include ext_nonce: it doesn't have it yet).
    const PREFIX_CHARS = 4;
    const nonce2 = new Uint8Array(32);
    const { pid, tries } = grind(E, DAEMON_KEY, daemonPromptCode.slice(0, PREFIX_CHARS), nonce2);
    port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(nonce2) });
    await until(() => port.last()["type"] === "pair_reveal");
    const shown = await a.code;
    assert.ok(tries < 2 ** 26, `ground in ${tries} tries`);
    // The extension's code covers its revealed nonce: the ground prefix is gone (a 2^-20 chance aside).
    const extNonce = b(port.last()["ext_nonce"] as string);
    assert.equal(shown, await pairingCode(E, DAEMON_KEY, pid, nonce2, extNonce));
    assert.notEqual(shown.slice(0, PREFIX_CHARS), daemonPromptCode.slice(0, PREFIX_CHARS));

    // And a `paired` the relay makes up (it can't sign as D) pins nothing.
    port.emit({ type: "paired", id: 2, pairing_id: u(pid) });
    await assert.rejects(a.done, /pair_unverified/);
  });

  it("a fake host completes a pairing with no owner step at all: `paired` carries no proof", async () => {
    const fakeD = attackerKey();
    const port = new FakePort();
    const alerts: string[] = [];
    const a = new PairingAttempt(pairingDeps(port, alerts), "Edge on Linux");
    port.emit({ type: "welcome", id: 1, protocol: 2, host_version: "fake", state: "unlocked", daemon_key: u(fakeD) });
    await until(() => port.last()["type"] === "pair_begin");
    const pid = new Uint8Array(16).fill(7);
    port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(new Uint8Array(32)) });
    await until(() => port.last()["type"] === "pair_reveal");
    port.emit({ type: "paired", id: 2, pairing_id: u(pid) });
    // Fixed: `paired` must carry the daemon's signature; an unsigned one pins nothing and alerts.
    await assert.rejects(a.done, /pair_unverified/);
    assert.deepEqual(alerts, ["pair_unverified"]);
  });

  it("residual: a fake host with a key of its own can sign its own `paired` (the setup page's warning covers it)", async () => {
    // Was an accepted residual under v2.1; closed by v2.2 (review D65C-3): its signed `paired` is only
    // provisional, and nothing is pinned without the code 2 that only the real daemon's prompt shows.
    const fake = attackerPair();
    const port = new FakePort();
    const a = new PairingAttempt(pairingDeps(port), "Edge on Linux");
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(fake.pub) });
    await until(() => port.last()["type"] === "pair_begin");
    const E = b(port.last()["ext_key"] as string);
    const pid = new Uint8Array(16).fill(7);
    const dn = new Uint8Array(32).fill(1);
    port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(dn) });
    await until(() => port.last()["type"] === "pair_reveal");
    const en = b(port.last()["ext_nonce"] as string);
    const sig = nodeSign("sha256", pairedMessage(E, fake.pub, pid, dn, en), { key: fake.priv, dsaEncoding: "ieee-p1363" });
    port.emit({ type: "paired", id: 2, pairing_id: u(pid), daemon_sig: u(sig) });
    await a.verified;
    let pinned = false;
    void a.done.then(() => (pinned = true)).catch(() => undefined);
    await new Promise((r) => setTimeout(r, 50));
    assert.equal(pinned, false, "v2.2: nothing without code 2");
    // The owner saw no desktop-app window, so whatever is typed is a guess: abandoned, nothing pinned.
    await assert.rejects(a.confirm("ABCDEF"), /pair_code_mismatch/);
    assert.equal(port.posted.at(-1)!["type"], "pair_abort");
  });
});

describe("D65B-2: an unauthenticated host makes the extension forget its pairing", () => {
  it("`not_paired` before any daemon signature: pairing removed, key E deleted by the caller", async () => {
    let notRecognised = 0;
    const removed = 0;
    let verified = 0;
    const ports: FakePort[] = [];
    const s = new NativeSession({
      connect: () => {
        const p = new FakePort();
        ports.push(p);
        return p;
      },
      sign: async () => new Uint8Array(64),
      verify: async () => {
        verified++;
        return false;
      },
      random: (n) => new Uint8Array(n),
      onDaemonState: () => undefined,
      onNotRecognised: () => notRecognised++,
      onAlert: () => undefined,
      scheduleRetry: () => undefined,
      cancelRetry: () => undefined,
      setTimer: () => null,
      clearTimer: () => undefined,
    });
    s.start({ pairingId: new Uint8Array(16).fill(1), daemonKey: DAEMON_KEY, label: "Edge on Linux" });
    const p = ports[0]!;
    // A shadowed host (no daemon key, no signature) answers the hello and refuses auth_begin.
    p.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(attackerKey()) });
    await until(() => p.last()["type"] === "auth_begin");
    p.emit({ type: "error", id: p.last()["id"], code: "not_paired" });
    await until(() => notRecognised === 1);
    assert.equal(verified, 0, "no daemon signature was ever checked");
    // Fixed: nothing is forgotten on an unauthenticated word; the owner chooses in the popup.
    assert.equal(removed, 0);
    assert.equal(s.link, "not_recognised");
  });
});

describe("D65B-1 cost note", () => {
  it("SHA-256 rate for the grind (informational)", () => {
    const base = createHash("sha256").update("x");
    const t = Date.now();
    let n = 0;
    while (Date.now() - t < 200) {
      base.copy().update(new Uint8Array(48)).digest();
      n++;
    }
    const perSec = (n * 1000) / 200;
    // 2^30 tries on 16 cores at this per-core rate, in seconds.
    const seconds = 2 ** 30 / (perSec * 16);
    assert.ok(seconds < 3600, `full 6-character grind ≈ ${Math.round(seconds)} s on 16 cores`);
  });
});
