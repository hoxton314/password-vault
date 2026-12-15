import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MISSING_HOST_RETRY_MS, NativeLockFollower, backoffMs, isHostMissing, parseNativeMessage, type NativePortLike } from "../../src/background/native-lock.js";

class FakePort implements NativePortLike {
  posted: unknown[] = [];
  private msg: Array<(m: unknown) => void> = [];
  private disc: Array<(e: string | undefined) => void> = [];
  disconnected = false;
  post(m: unknown): void {
    this.posted.push(m);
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
}

function setup() {
  const ports: FakePort[] = [];
  const locks: string[] = [];
  const retries: number[] = [];
  let cancelled = 0;
  const f = new NativeLockFollower({
    connect: () => {
      const p = new FakePort();
      ports.push(p);
      return p;
    },
    onLock: (r) => locks.push(r),
    scheduleRetry: (ms) => retries.push(ms),
    cancelRetry: () => cancelled++,
  });
  return { f, ports, locks, retries, cancelled: () => cancelled };
}

describe("native lock follow", () => {
  it("says hello with protocol 1", () => {
    const { f, ports } = setup();
    f.start();
    assert.deepEqual(ports[0]!.posted, [{ type: "hello", id: 1, protocol: 1 }]);
  });

  it("locks on the locked event, whatever the reason", () => {
    const { f, ports, locks } = setup();
    f.start();
    ports[0]!.emit({ type: "welcome", id: 1, protocol: 1, host_version: "0.0.0", state: "unlocked" });
    ports[0]!.emit({ type: "event", event: "locked", reason: "screen_locked" });
    ports[0]!.emit({ type: "event", event: "locked" });
    assert.deepEqual(locks, ["daemon_locked", "daemon_locked"]);
  });

  it("does not lock on daemon_unavailable or other states", () => {
    const { f, ports, locks } = setup();
    f.start();
    ports[0]!.emit({ type: "event", event: "daemon_unavailable" });
    ports[0]!.emit({ type: "event", event: "state", state: "locked" });
    ports[0]!.emit({ type: "event", event: "unlocked" });
    ports[0]!.emit({ type: "status", id: 2, state: "locked" });
    ports[0]!.emit("garbage");
    assert.deepEqual(locks, []);
  });

  it("a missing host is silent and retried hourly", () => {
    const { f, ports, retries, locks } = setup();
    f.start();
    ports[0]!.drop("Specified native messaging host not found.");
    assert.deepEqual(retries, [MISSING_HOST_RETRY_MS]);
    assert.deepEqual(locks, []);
    f.retry();
    assert.equal(ports.length, 2);
  });

  it("backs off on unexpected disconnects and resets after welcome", () => {
    const { f, ports, retries } = setup();
    f.start();
    ports[0]!.drop("Native host has exited.");
    f.retry();
    ports[1]!.drop(undefined);
    f.retry();
    ports[2]!.emit({ type: "welcome", id: 1, protocol: 1, state: "locked" });
    ports[2]!.drop(undefined);
    assert.deepEqual(retries, [30_000, 60_000, 30_000]);
  });

  it("stop closes the port, cancels retries and ignores late events", () => {
    const { f, ports, locks, cancelled } = setup();
    f.start();
    const p = ports[0]!;
    f.stop();
    assert.ok(p.disconnected);
    assert.equal(cancelled(), 1);
    p.emit({ type: "event", event: "locked" });
    f.retry();
    assert.deepEqual(locks, []);
    assert.equal(ports.length, 1);
  });

  it("P4B-9: `following` only after a welcome with protocol 1; another protocol is dropped", () => {
    const { f, ports } = setup();
    f.start();
    assert.equal(f.following, false, "port open but no welcome yet");
    ports[0]!.emit({ type: "welcome", id: 1, protocol: 1, host_version: "0.0.0", state: "unlocked" });
    assert.equal(f.following, true);
    f.stop();
    assert.equal(f.following, false);
    const g = setup();
    g.f.start();
    g.ports[0]!.emit({ type: "welcome", id: 1, protocol: 2, host_version: "9.0.0", state: "unlocked" });
    assert.equal(g.f.following, false);
    assert.ok(g.ports[0]!.disconnected);
    assert.equal(g.retries.length, 1);
  });

  it("helpers", () => {
    assert.ok(isHostMissing("Specified native messaging host not found."));
    assert.ok(isHostMissing("Access to the specified native messaging host is forbidden."));
    assert.ok(!isHostMissing("Native host has exited."));
    assert.ok(!isHostMissing(undefined));
    assert.equal(backoffMs(100, false), 1_800_000);
    assert.equal(parseNativeMessage({ type: "welcome", protocol: 1 }).kind, "other");
  });
});
