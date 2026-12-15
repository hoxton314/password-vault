// D72 `{"t":"vault"}` in the worker (src/background/vault-nudge.ts): review fixes H2 (a lock never
// waits for a nudge sync; a sync of an older unlock never writes) and M1 (only the verification class
// alerts and locks; a gone session locks; anything else is ignored).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type NudgeResult, VaultNudge, lockIfCurrent } from "../../src/background/vault-nudge.js";
import { settle } from "./paste-fakes.js";

function rig(result: () => Promise<NudgeResult>) {
  let gen = 1;
  let active = true;
  const log: string[] = [];
  // The worker's one-operation chain (`serial` in index.ts).
  let chain: Promise<unknown> = Promise.resolve();
  const serial = <T>(fn: () => Promise<T>): Promise<T> => {
    const p = chain.then(fn, fn);
    chain = p.catch(() => undefined);
    return p;
  };
  // As index.ts: every consequence re-checks the generation it was given.
  const lockGuarded = lockIfCurrent({ generation: () => gen, serial, active: () => active, lock: async () => void log.push("lock") });
  const n = new VaultNudge({
    active: () => active,
    generation: () => gen,
    sync: result,
    persist: async (_ds, g) => {
      if (g === gen) log.push("persist");
    },
    alert: async (c, g) => {
      if (g === gen) log.push(`alert:${c}`);
    },
    lock: (g) => lockGuarded(g),
  });
  return {
    n,
    log,
    serial,
    lockGuarded,
    lockNow: () =>
      serial(async () => {
        gen++;
        active = false;
        log.push("user-lock");
      }),
    unlockNow: () =>
      serial(async () => {
        gen++;
        active = true;
        log.push("user-unlock");
      }),
  };
}

describe("vault nudge (review H2, M1)", () => {
  it("a lock completes at once while a nudge sync hangs; the late sync then writes nothing", async () => {
    let release: (r: NudgeResult) => void = () => undefined;
    const r = rig(() => new Promise((res) => (release = res)));
    const nudge = r.n.nudge();
    await settle();
    let locked = false;
    void r.lockNow().then(() => (locked = true));
    await settle();
    assert.equal(locked, true, "the lock didn't queue behind the sync");
    release({ ok: true, deviceState: "AAAA" });
    await nudge;
    assert.deepEqual(r.log, ["user-lock"], "no persist after the lock");
  });

  it("persists after a good sync of the same unlock", async () => {
    const r = rig(async () => ({ ok: true, deviceState: "AAAA" }));
    await r.n.nudge();
    assert.deepEqual(r.log, ["persist"]);
  });

  it("verification failures alert and lock; a gone session locks without an alert; the rest is ignored", async () => {
    for (const [failure, code, want] of [
      ["verification", "rollback", ["alert:rollback", "lock"]],
      ["verification", "fork", ["alert:fork", "lock"]],
      ["session", "session_expired", ["lock"]],
      ["other", "unavailable", []],
      ["other", "transport", []],
      ["other", "protocol", []],
    ] as const) {
      const r = rig(async () => ({ ok: false, code, failure }));
      await r.n.nudge();
      await settle();
      assert.deepEqual(r.log, want, `${failure}/${code}`);
    }
  });

  it("one sync at a time; a nudge meanwhile runs one more after it", async () => {
    let calls = 0;
    let release: () => void = () => undefined;
    const r = rig(() => {
      calls++;
      return new Promise((res) => (release = () => res({ ok: true, deviceState: "A" })));
    });
    void r.n.nudge();
    void r.n.nudge();
    void r.n.nudge();
    await settle();
    assert.equal(calls, 1);
    release();
    await settle();
    assert.equal(calls, 2, "the nudges that came meanwhile are one more sync");
    release();
    await settle();
    assert.equal(calls, 2);
  });

  it("a session-class failure of an older unlock's sync, arriving after lock + a new unlock, does nothing", async () => {
    let release: (r: NudgeResult) => void = () => undefined;
    const r = rig(() => new Promise((res) => (release = res)));
    const nudge = r.n.nudge();
    await settle();
    await r.lockNow();
    await r.unlockNow();
    release({ ok: false, code: "unauthorized", failure: "session" });
    await nudge;
    await settle();
    assert.deepEqual(r.log, ["user-lock", "user-unlock"], "the new unlock stays");
    // A verification failure of the old unlock: no alert and no lock either.
    const v = rig(() => new Promise((res) => (release = res)));
    const n2 = v.n.nudge();
    await settle();
    await v.lockNow();
    await v.unlockNow();
    release({ ok: false, code: "rollback", failure: "verification" });
    await n2;
    await settle();
    assert.deepEqual(v.log, ["user-lock", "user-unlock"]);
  });

  it("a lock queued in the worker's chain behind a lock + unlock doesn't lock the new unlock", async () => {
    let releaseChain: () => void = () => undefined;
    let releaseSync: (x: NudgeResult) => void = () => undefined;
    const r = rig(() => new Promise((res) => (releaseSync = res)));
    // The chain is busy; a lock and an unlock wait in it.
    void r.serial(() => new Promise<void>((res) => (releaseChain = res)));
    const nudge = r.n.nudge();
    await settle();
    void r.lockNow();
    void r.unlockNow();
    // The failure comes while the generation is still the old one: its lock queues behind them.
    releaseSync({ ok: false, code: "device_revoked", failure: "session" });
    await settle();
    releaseChain();
    await nudge;
    await settle();
    assert.deepEqual(r.log, ["user-lock", "user-unlock"], "checked again inside the chain");
  });
});

describe("socket close 4403 (lockIfCurrent)", () => {
  it("locks the unlock it came under, not a newer one", async () => {
    let gen = 1;
    let active = true;
    const log: string[] = [];
    let chain: Promise<unknown> = Promise.resolve();
    const serial = <T>(fn: () => Promise<T>): Promise<T> => {
      const p = chain.then(fn, fn);
      chain = p.catch(() => undefined);
      return p;
    };
    const lockOnClose = lockIfCurrent({ generation: () => gen, serial, active: () => active, lock: async () => void log.push("lock") });
    // A close of the current session: locks.
    await lockOnClose();
    assert.deepEqual(log, ["lock"]);
    // A close of the old session arriving (generation taken) while a lock + unlock are queued.
    log.length = 0;
    const staleGen = gen;
    void serial(async () => {
      gen++;
      active = false;
    });
    void serial(async () => {
      gen++;
      active = true;
    });
    await lockOnClose(staleGen);
    assert.deepEqual(log, [], "a stale close after a new unlock does nothing");
  });
});
