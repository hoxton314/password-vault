// D65 review B fixes in the service worker's paired mode (paired-mode.ts) and the paired passkey
// response check (paired-passkey-check.ts): D65B-2 (re-pairing with another daemon key waits for the
// owner), D65B-3 (the owner's lock sticks when the desktop app didn't confirm it), D65B-6 (pending keys
// per attempt), review B C3 (rpIdHash / UV / credential id). Fake ports, real P-256 signatures.

import assert from "node:assert/strict";
import { createHash, createPrivateKey, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { describe, it } from "node:test";
import type { NativePortLike } from "../../src/background/native-lock.js";
import { PairedMode, type PairedModeDeps } from "../../src/background/paired-mode.js";
import { pairedCredentialOk } from "../../src/background/paired-passkey-check.js";
import { authDaemonMessage, pairedMessage, pairingCode2 } from "../../src/shared/nm-protocol.js";
import { VECTORS } from "./nm-vectors.js";

const b = (s: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(s, "base64url"));
const u = (x: Uint8Array): string => Buffer.from(x).toString("base64url");
const priv = (k: "daemon" | "extension") => createPrivateKey({ key: Buffer.from(VECTORS.keys[k].private_key_pkcs8, "base64url"), format: "der", type: "pkcs8" });
const DAEMON_KEY = b(VECTORS.keys.daemon.public_key);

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
  last(): Record<string, unknown> {
    return this.posted.at(-1)!;
  }
}

/** A key store as ext-key.ts, in memory; each pending slot gets its own (fake) public key. */
function fakeKeys() {
  const pending = new Map<string, Uint8Array>();
  let active: Uint8Array | null = null;
  const log: string[] = [];
  let gate: Promise<void> = Promise.resolve();
  return {
    pending,
    log,
    get active() {
      return active;
    },
    /** Holds generatePending until `release()`. */
    hold(): () => void {
      let release!: () => void;
      gate = new Promise((r) => (release = r));
      return release;
    },
    keys: {
      generatePending: async (slot: string) => {
        await gate;
        const k = new Uint8Array(65);
        k[0] = 4;
        k.set(createHash("sha256").update(slot).digest(), 1);
        pending.set(slot, k);
        log.push(`gen:${slot}`);
        return k;
      },
      promotePending: async (slot: string) => {
        const k = pending.get(slot);
        if (!k) throw new Error("no_pending_key");
        active = k;
        pending.delete(slot);
        log.push(`promote:${slot}`);
      },
      discardPending: async (slot: string) => {
        pending.delete(slot);
        log.push(`discard:${slot}`);
      },
      discardPendingExcept: async (keep: () => readonly string[]) => {
        const kept = new Set(keep());
        for (const slot of [...pending.keys()]) {
          if (kept.has(slot)) continue;
          pending.delete(slot);
          log.push(`sweep:${slot}`);
        }
      },
      forget: async () => {
        active = null;
        pending.clear();
      },
      signActive: async (m: Uint8Array) => new Uint8Array(nodeSign("sha256", m, { key: priv("extension"), dsaEncoding: "ieee-p1363" })),
      verifyDaemon: async (k: Uint8Array, m: Uint8Array, s: Uint8Array) => {
        const key = await crypto.subtle.importKey("raw", new Uint8Array(k), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
        return crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, new Uint8Array(s), new Uint8Array(m));
      },
    },
  };
}

function memLocal() {
  const m = new Map<string, unknown>();
  return {
    m,
    get: async (k: string) => m.get(k),
    set: async (k: string, v: unknown) => void m.set(k, v),
    remove: async (k: string) => void m.delete(k),
  };
}

function setup(connect: () => NativePortLike) {
  const k = fakeKeys();
  const local = memLocal();
  const alerts: string[] = [];
  const pm = new PairedMode({
    connect,
    keys: k.keys,
    local: local as unknown as PairedModeDeps["local"],
    storageKey: "pv_pairing",
    latchKey: "pv_paired_lock_latch",
    onDaemonState: () => undefined,
    onAlert: (c) => alerts.push(c),
    scheduleRetry: () => undefined,
    cancelRetry: () => undefined,
    activeTabUrl: async () => null,
    copyToClipboard: async () => undefined,
  });
  return { pm, k, local, alerts };
}

/**
 * Drives one pairing on `port` as a daemon with key `dKey`/`dPriv` and answers `paired`, signed
 * (provisional, v2.2). Returns the code 2 its prompt would show.
 */
async function daemonPairs(port: FakePort, dKey: Uint8Array, dPriv: ReturnType<typeof createPrivateKey>, pid = new Uint8Array(16).fill(3)): Promise<string> {
  port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(dKey) });
  await until(() => port.last()["type"] === "pair_begin");
  const ek = b(port.last()["ext_key"] as string);
  const dn = new Uint8Array(32).fill(5);
  port.emit({ type: "pair_pending", id: 2, pairing_id: u(pid), daemon_nonce: u(dn) });
  await until(() => port.last()["type"] === "pair_reveal");
  const en = b(port.last()["ext_nonce"] as string);
  port.emit({ type: "ok", id: 3 });
  const sig = nodeSign("sha256", pairedMessage(ek, dKey, pid, dn, en), { key: dPriv, dsaEncoding: "ieee-p1363" });
  port.emit({ type: "paired", id: 2, pairing_id: u(pid), daemon_sig: u(sig) });
  return pairingCode2(ek, dKey, pid, dn, en);
}

/** v2.2: waits for the verified `paired`, types code 2, and the daemon answers `ok` to `pair_confirm`. */
async function confirmed(pm: PairedMode, port: FakePort, code2: string): Promise<{ keyChanged: boolean }> {
  await pm.wait();
  const r = pm.confirm(code2.toLowerCase());
  await until(() => port.last()["type"] === "pair_confirm");
  port.emit({ type: "ok", id: port.last()["id"] });
  return r;
}

describe("D65B-2: re-pairing with another daemon key", () => {
  it("first pairing: accepted as is; a later pairing with a different key waits for the owner, pins nothing", async () => {
    const ports: FakePort[] = [];
    const t = setup(() => {
      const p = new FakePort();
      ports.push(p);
      return p;
    });
    void t.pm.begin("Edge on Linux");
    await until(() => ports.length === 1);
    const first = await confirmed(t.pm, ports[0]!, await daemonPairs(ports[0]!, DAEMON_KEY, priv("daemon")));
    assert.equal(first.keyChanged, false);
    t.pm.adopt(await t.pm.accept());
    assert.ok(t.local.m.has("pv_pairing"));
    const pinned = t.local.m.get("pv_pairing");
    const activeBefore = t.k.active;

    // Pairing again, now with another daemon key.
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = other.publicKey.export({ format: "jwk" });
    const otherKey = new Uint8Array(Buffer.concat([Buffer.from([4]), Buffer.from(jwk.x!, "base64url"), Buffer.from(jwk.y!, "base64url")]));
    void t.pm.begin("Edge on Linux");
    await until(() => ports.length === 3); // [1] is the session's own connection
    const again = await confirmed(t.pm, ports[2]!, await daemonPairs(ports[2]!, otherKey, other.privateKey));
    assert.equal(again.keyChanged, true);
    assert.deepEqual(t.local.m.get("pv_pairing"), pinned, "nothing pinned before the owner accepts");
    assert.equal(t.k.active, activeBefore, "key E unchanged");
    // The owner cancels: the held key is discarded.
    t.pm.cancel();
    await until(() => t.k.pending.size === 0);
    assert.equal(t.pm.holding, false);
    await assert.rejects(t.pm.accept(), /no_pairing/);
    t.pm.session.stop();
  });
});

describe("D65B-3: the owner's Lock sticks when the desktop app didn't confirm it", () => {
  it("link down: ownerLock reports false and latches (persisted); Unlock in the desktop app releases it", async () => {
    const t = setup(() => {
      throw new Error("no host");
    });
    t.local.m.set("pv_pairing", { pairingId: u(new Uint8Array(16).fill(1)), daemonKey: u(DAEMON_KEY), label: "Edge on Linux" });
    assert.equal(await t.pm.load(), true);
    assert.equal(t.pm.lockLatched, false);
    assert.equal(await t.pm.ownerLock(), false);
    assert.equal(t.pm.lockLatched, true);
    assert.equal(t.local.m.get("pv_paired_lock_latch"), true);
    // A restarted worker keeps it.
    const t2 = setup(() => {
      throw new Error("no host");
    });
    for (const [k, v] of t.local.m) t2.local.m.set(k, v);
    await t2.pm.load();
    assert.equal(t2.pm.lockLatched, true);
    // The owner's explicit unlock releases it (even if the desktop app can't be reached right now).
    await assert.rejects(t2.pm.unlockRequest());
    assert.equal(t2.pm.lockLatched, false);
    assert.equal(t2.local.m.has("pv_paired_lock_latch"), false);
    t.pm.session.stop();
    t2.pm.session.stop();
  });

  it("authenticated and the daemon confirms: no latch; the daemon refusing or timing out: latch", async () => {
    const ports: FakePort[] = [];
    const t = setup(() => {
      const p = new FakePort();
      ports.push(p);
      return p;
    });
    const pid = b(VECTORS.auth.pairing_id);
    t.local.m.set("pv_pairing", { pairingId: u(pid), daemonKey: u(DAEMON_KEY), label: "Edge on Linux" });
    await t.pm.load();
    t.pm.start();
    const port = ports[0]!;
    port.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await until(() => port.last()["type"] === "auth_begin");
    const en = b(port.last()["ext_nonce"] as string);
    const dn = new Uint8Array(32).fill(9);
    const sig = nodeSign("sha256", authDaemonMessage(pid, en, dn), { key: priv("daemon"), dsaEncoding: "ieee-p1363" });
    port.emit({ type: "auth_challenge", id: port.last()["id"], daemon_nonce: u(dn), daemon_sig: u(sig) });
    await until(() => port.last()["type"] === "auth_finish");
    port.emit({ type: "authenticated", id: port.last()["id"], state: "unlocked" });
    await until(() => t.pm.session.link === "authenticated");

    const ok = t.pm.ownerLock();
    await until(() => port.last()["type"] === "lock");
    port.emit({ type: "ok", id: port.last()["id"] });
    assert.equal(await ok, true);
    assert.equal(t.pm.lockLatched, false);

    const refused = t.pm.ownerLock();
    await until(() => port.posted.filter((m) => m["type"] === "lock").length === 2);
    port.emit({ type: "error", id: port.last()["id"], code: "internal", message: "x" });
    assert.equal(await refused, false);
    assert.equal(t.pm.lockLatched, true);
    t.pm.session.stop();
  });
});

describe("D65B-6: pending keys are per attempt", () => {
  it("quick Cancel → Start again: the old attempt's late key is discarded, the new attempt's key is the one promoted", async () => {
    const ports: FakePort[] = [];
    const t = setup(() => {
      const p = new FakePort();
      ports.push(p);
      return p;
    });
    // The first attempt's key generation is slow.
    const release = t.k.hold();
    void t.pm.begin("Edge on Linux").catch(() => undefined);
    ports[0]!.emit({ type: "welcome", id: 1, protocol: 2, state: "unlocked", daemon_key: u(DAEMON_KEY) });
    await new Promise((r) => setTimeout(r, 20));
    // Cancel + start again while the old key is still being made.
    t.pm.cancel();
    const second = t.pm.begin("Edge on Linux");
    release();
    await until(() => ports.length === 2);
    const code2 = await daemonPairs(ports[1]!, DAEMON_KEY, priv("daemon"));
    await second;
    const r = await confirmed(t.pm, ports[1]!, code2);
    const sentKey = b(ports[1]!.posted.find((m) => m["type"] === "pair_begin")!["ext_key"] as string);
    await t.pm.accept();
    assert.deepEqual(t.k.active, sentKey, "the promoted key is the one the daemon pinned");
    await until(() => t.k.pending.size === 0);
    const gens = t.k.log.filter((l) => l.startsWith("gen:"));
    assert.equal(gens.length, 2);
    assert.ok(t.k.log.includes(`discard:${gens[0]!.slice(4)}`), "the cancelled attempt's own key is discarded");
    assert.equal(r.keyChanged, false);
    assert.ok(ports[0]!.disconnected);
  });
});

// ---------------------------------------------------------------------------------------------------

const RP = "example.test";
const rpHash = (rp: string): Buffer => createHash("sha256").update(rp).digest();

function authData(rp: string, flags: number, attestedId?: Uint8Array): Uint8Array {
  const parts = [rpHash(rp), Buffer.from([flags]), Buffer.alloc(4)];
  if (attestedId) {
    const len = Buffer.alloc(2);
    len.writeUInt16BE(attestedId.length);
    parts.push(Buffer.alloc(16), len, Buffer.from(attestedId), Buffer.from([0xa0]));
  }
  return new Uint8Array(Buffer.concat(parts));
}

function cred(id: Uint8Array, ad: Uint8Array): string {
  return JSON.stringify({ id: u(id), rawId: u(id), type: "public-key", response: { authenticatorData: u(ad), clientDataJSON: "e30" } });
}

describe("paired passkey response check (review B C3)", () => {
  const id = new Uint8Array(16).fill(0x42);
  const UP_UV = 0x01 | 0x04 | 0x08 | 0x10;
  it("get: right rpIdHash, UV, the picked and allowed credential", async () => {
    const opts = JSON.stringify({ challenge: "AA", rpId: RP, allowCredentials: [{ type: "public-key", id: u(id) }] });
    assert.ok(await pairedCredentialOk("get", cred(id, authData(RP, UP_UV)), RP, { credentialId: u(id), optionsJson: opts }));
    assert.ok(await pairedCredentialOk("get", cred(id, authData(RP, UP_UV)), RP, { credentialId: u(id), optionsJson: JSON.stringify({ challenge: "AA" }) }));
  });
  it("get: refuses another RP, no UV, another credential, one outside allowCredentials", async () => {
    const opts = JSON.stringify({ challenge: "AA" });
    assert.equal(await pairedCredentialOk("get", cred(id, authData("evil.test", UP_UV)), RP, { credentialId: u(id), optionsJson: opts }), false);
    assert.equal(await pairedCredentialOk("get", cred(id, authData(RP, 0x01)), RP, { credentialId: u(id), optionsJson: opts }), false);
    assert.equal(await pairedCredentialOk("get", cred(id, authData(RP, UP_UV)), RP, { credentialId: u(new Uint8Array(16)), optionsJson: opts }), false);
    const other = JSON.stringify({ challenge: "AA", allowCredentials: [{ type: "public-key", id: u(new Uint8Array(16)) }] });
    assert.equal(await pairedCredentialOk("get", cred(id, authData(RP, UP_UV)), RP, { credentialId: u(id), optionsJson: other }), false);
    assert.equal(await pairedCredentialOk("get", "not json", RP, { credentialId: u(id), optionsJson: opts }), false);
    const mismatched = JSON.stringify({ id: u(id), rawId: u(new Uint8Array(16)), type: "public-key", response: { authenticatorData: u(authData(RP, UP_UV)) } });
    assert.equal(await pairedCredentialOk("get", mismatched, RP, { credentialId: u(id), optionsJson: opts }), false);
  });
  it("create: rpIdHash, UV, AT and the attested id = id", async () => {
    assert.ok(await pairedCredentialOk("create", cred(id, authData(RP, UP_UV | 0x40, id)), RP));
    assert.equal(await pairedCredentialOk("create", cred(id, authData(RP, (UP_UV | 0x40) & ~0x04, id)), RP), false, "no UV");
    assert.equal(await pairedCredentialOk("create", cred(id, authData("evil.test", UP_UV | 0x40, id)), RP), false, "another RP");
    assert.equal(await pairedCredentialOk("create", cred(id, authData(RP, UP_UV | 0x40, new Uint8Array(16))), RP), false, "attested id differs");
    assert.equal(await pairedCredentialOk("create", cred(id, authData(RP, UP_UV)), RP), false, "no attested data");
  });
});

// Review D65D-2 (docs/spec/review/d65-pairing-d.md, Resolution).
describe("D65D-2: no pair_abort once confirming; stale pending keys are swept", () => {
  it("worker start: every pending key E left behind is discarded", async () => {
    const t = setup(() => {
      throw new Error("no host");
    });
    t.k.pending.set("aaaa", new Uint8Array(65));
    t.k.pending.set("bbbb", new Uint8Array(65));
    assert.equal(await t.pm.load(), false);
    assert.equal(t.k.pending.size, 0);
    assert.ok(t.k.log.includes("sweep:aaaa") && t.k.log.includes("sweep:bbbb"));
  });

  it("a second tab's Start while the first attempt is confirming waits for the daemon's answer, sends no pair_abort, pins nothing of the first", async () => {
    const ports: FakePort[] = [];
    const t = setup(() => {
      const p = new FakePort();
      ports.push(p);
      return p;
    });
    void t.pm.begin("Edge on Linux");
    await until(() => ports.length === 1);
    const code2 = await daemonPairs(ports[0]!, DAEMON_KEY, priv("daemon"));
    await t.pm.wait();
    const first = t.pm.confirm(code2);
    first.catch(() => undefined);
    await until(() => ports[0]!.last()["type"] === "pair_confirm");
    // Another setup tab starts a pairing now.
    const second = t.pm.begin("Edge on Linux");
    second.catch(() => undefined);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(ports.length, 1, "the new attempt waits");
    assert.ok(!ports[0]!.posted.some((m) => m["type"] === "pair_abort"));
    assert.equal(ports[0]!.disconnected, false);
    // The daemon stored it (it shows in Paired browsers, where the owner can remove it); nothing here.
    ports[0]!.emit({ type: "ok", id: 4 });
    await assert.rejects(first, /pair_cancelled/);
    assert.ok(!ports[0]!.posted.some((m) => m["type"] === "pair_abort"));
    await until(() => ports.length === 2);
    const firstSlot = t.k.log.find((l) => l.startsWith("gen:"))!.slice(4);
    await until(() => !t.k.pending.has(firstSlot));
    assert.equal(t.k.active, null, "nothing promoted");
    assert.equal(t.local.m.has("pv_pairing"), false, "nothing pinned");
    t.pm.cancel();
  });

  it("only labels from the fixed set are sent (D65D-1)", async () => {
    const ports: FakePort[] = [];
    const t = setup(() => {
      const p = new FakePort();
      ports.push(p);
      return p;
    });
    await assert.rejects(t.pm.begin("Code for your browser: 554SGJ"), /bad_request/);
    await assert.rejects(t.pm.begin("Chrome on this computer"), /bad_request/);
    assert.equal(ports.length, 0, "nothing sent");
  });
});
