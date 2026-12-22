import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SaveStash, displayHost } from "../../src/offscreen/save-stash.js";
import { CodeError } from "../../src/shared/port-rpc.js";

const V = "dmF1bHQtMDAwMDAwMDAwMQ";
const I = "aXRlbS0wMDAwMDAwMDAwMQ";

function setup(o: { unlocked?: boolean; decision?: unknown; matches?: unknown[] } = {}) {
  let now = 1_000;
  let unlocked = o.unlocked ?? true;
  let decision: unknown = o.decision ?? { action: "new" };
  const calls: Array<[string, unknown]> = [];
  const timers = new Map<number, { fn: () => void; at: number }>();
  let nextTimer = 1;
  const stash = new SaveStash({
    vault: {
      unlocked: () => unlocked,
      findForSave: async (p) => {
        calls.push(["findForSave", p]);
        return decision;
      },
      match: async (p) => {
        calls.push(["match", p]);
        return { matches: o.matches ?? [], siblings: [], context_warning: null };
      },
      saveLogin: async (p) => {
        calls.push(["saveLogin", p]);
        return { item: { vault_id: V, item_id: I }, deviceState: "AQID" };
      },
      updatePassword: async (p) => {
        calls.push(["updatePassword", p]);
        return { deviceState: "AQID" };
      },
      setNeverSave: async (p) => {
        calls.push(["setNeverSave", p]);
        return { changed: true, deviceState: "BAUG" };
      },
      reauthenticate: async (p) => {
        calls.push(["reauthenticate", p]);
        return null;
      },
    },
    now: () => now,
    setTimer: (fn, ms) => {
      const id = nextTimer++;
      timers.set(id, { fn, at: now + ms });
      return id;
    },
    clearTimer: (t) => void timers.delete(t as number),
  });
  return {
    stash,
    calls,
    advance(ms: number) {
      now += ms;
      for (const [id, t] of [...timers]) if (t.at <= now) {
        timers.delete(id);
        t.fn();
      }
    },
    setUnlocked: (v: boolean) => (unlocked = v),
    setDecision: (d: unknown) => (decision = d),
    timers,
  };
}

const URL1 = "https://login.example.test/signin?next=/home";

describe("SaveStash", () => {
  it("captures a new login and saves it on commit with the page URL", async () => {
    const s = setup();
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "pw-1", false), { action: "new" });
    assert.deepEqual(await s.stash.peek(1), { host: "login.example.test", username: "alice", action: "new", generated: false, sensitive: false });
    assert.deepEqual(await s.stash.commit(1, "new"), { done: "saved", deviceState: "AQID", icon: null, host: "login.example.test" });
    assert.deepEqual(s.calls.at(-1), ["saveLogin", { url: URL1, username: "alice", password: "pw-1", title: null, vaultId: null }]);
    assert.equal(await s.stash.peek(1), null);
    assert.equal(s.timers.size, 0);
  });

  it("update uses the decision's item ids", async () => {
    const s = setup({ decision: { action: "update", vault_id: V, item_id: I } });
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "pw-2", false), { action: "update" });
    assert.deepEqual(await s.stash.commit(1, "update"), { done: "updated", deviceState: "AQID", icon: null, host: "login.example.test" });
    assert.deepEqual(s.calls.at(-1), ["updatePassword", { vaultId: V, itemId: I, url: URL1, password: "pw-2" }]);
  });

  it("same: nothing stashed", async () => {
    const s = setup({ decision: { action: "same" } });
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "pw", false), { action: "same" });
    assert.equal(s.stash.size, 0);
  });

  it("refuses a commit whose decision changed", async () => {
    const s = setup();
    await s.stash.capture(1, URL1, "alice", "pw", false);
    s.setDecision({ action: "update", vault_id: V, item_id: I });
    await assert.rejects(s.stash.commit(1, "new"), (e) => e instanceof CodeError && e.code === "save_changed");
    assert.deepEqual(await s.stash.peek(1), { host: "login.example.test", username: "alice", action: "update", generated: false, sensitive: false });
  });

  it("C3 (regression): nothing is stashed while locked, and a lock drops what was there", async () => {
    const s = setup({ unlocked: false });
    await assert.rejects(s.stash.capture(7, URL1, "alice", "pw", false), { message: "locked" });
    assert.equal(s.stash.size, 0);
    s.setUnlocked(true);
    await s.stash.capture(7, URL1, "alice", "pw", false);
    s.setUnlocked(false);
    assert.equal(await s.stash.peek(7), null);
    assert.equal(s.stash.size, 0);
  });

  it("P4A-2 (regression): a sensitive update needs the MP (re-auth right before updatePassword)", async () => {
    const s = setup({ decision: { action: "update", vault_id: V, item_id: I, sensitive: true } });
    await s.stash.capture(1, URL1, "alice", "pw-3", false);
    assert.equal((await s.stash.peek(1))?.sensitive, true);
    await assert.rejects(s.stash.commit(1, "update"), { message: "reauth_required" });
    assert.ok(!s.calls.some(([m]) => m === "updatePassword"));
    assert.equal((await s.stash.commit(1, "update", [1, 2, 3])).done, "updated");
    assert.deepEqual(s.calls.slice(-2).map(([m]) => m), ["reauthenticate", "updatePassword"]);
  });

  it("P4B-5: a chosen vault goes to saveLogin", async () => {
    const s = setup();
    await s.stash.capture(1, URL1, "alice", "pw", false);
    await s.stash.commit(1, "new", null, V);
    assert.equal((s.calls.at(-1)![1] as { vaultId: string }).vaultId, V);
  });

  it("expires after 5 minutes", async () => {
    const s = setup();
    await s.stash.capture(1, URL1, "alice", "pw", false);
    s.advance(4 * 60_000);
    assert.notEqual(await s.stash.peek(1), null);
    s.advance(60_000);
    assert.equal(await s.stash.peek(1), null);
    assert.equal(s.stash.size, 0);
    await assert.rejects(s.stash.commit(1, "new"), { message: "no_pending_save" });
  });

  it("wipe drops everything; a new capture replaces the tab's entry", async () => {
    const s = setup();
    await s.stash.capture(1, URL1, "alice", "a", false);
    await s.stash.capture(1, URL1, "alice", "b", false);
    await s.stash.capture(2, URL1, "bob", "c", false);
    assert.equal(s.stash.size, 2);
    assert.equal(s.timers.size, 2);
    s.stash.wipe();
    assert.equal(s.stash.size, 0);
    assert.equal(s.timers.size, 0);
  });

  it("a username-less change form takes the only matching login's username", async () => {
    const s = setup({ matches: [{ username: "alice" }, { username: "alice" }] });
    await s.stash.capture(1, URL1, "", "new-pw", false);
    assert.deepEqual(s.calls.at(-1), ["findForSave", { url: URL1, username: "alice", password: "new-pw" }]);
    const t = setup({ matches: [{ username: "a" }, { username: "b" }] });
    await t.stash.capture(1, URL1, "", "new-pw", false);
    assert.deepEqual(t.calls.at(-1), ["findForSave", { url: URL1, username: "", password: "new-pw" }]);
  });

  it("generated entries keep the empty username", async () => {
    const s = setup({ matches: [{ username: "alice" }] });
    await s.stash.capture(1, URL1, "", "gen", true);
    assert.deepEqual(s.calls, [["findForSave", { url: URL1, username: "", password: "gen" }]]);
    assert.equal((await s.stash.peek(1))?.generated, true);
  });

  it("RPC handlers validate params", async () => {
    const s = setup();
    const h = s.stash.handlers;
    await assert.rejects(h["save.capture"]!({ tabId: 1, url: "javascript:x", username: "a", password: "p", generated: false }), { message: "bad_request" });
    await assert.rejects(h["save.capture"]!({ tabId: 1, url: URL1, username: "a", password: "", generated: false }), { message: "bad_request" });
    await assert.rejects(h["save.capture"]!({ tabId: -1, url: URL1, username: "a", password: "p", generated: false }), { message: "bad_request" });
    await assert.rejects(h["save.capture"]!({ tabId: 1, url: URL1, username: "a", password: "p", generated: false, x: 1 }), { message: "bad_request" });
    await assert.rejects(h["save.commit"]!({ tabId: 1, expect: "delete", mp: null, vaultId: null }), { message: "bad_request" });
    await assert.rejects(h["save.commit"]!({ tabId: 1, expect: "new" }), { message: "bad_request" });
    await assert.rejects(h["save.commit"]!({ tabId: 1, expect: "new", mp: "pw", vaultId: null }), { message: "bad_request" });
    assert.deepEqual(await h["save.capture"]!({ tabId: 1, url: URL1, username: "a", password: "p", generated: false }), { action: "new" });
    assert.equal(await h["save.count"]!({}), 1);
    await h["save.wipe"]!({});
    assert.equal(await h["save.count"]!({}), 0);
  });

  it("shows IDN hosts as punycode", () => {
    assert.equal(displayHost("https://bücher.example/login"), "xn--bcher-kva.example");
  });
});

describe("D115: Never here, Save as new", () => {
  it("a listed host: nothing is offered or kept for a submitted login; an update still is", async () => {
    const s = setup({ decision: { action: "never" } });
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "pw-1", false), { action: "same" });
    assert.equal(s.stash.size, 0);
    s.setDecision({ action: "update", vault_id: V, item_id: I, sensitive: false });
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "pw-1", false), { action: "update" });
  });

  it("a generated password is still offered there, also after the site's own submit", async () => {
    const s = setup({ decision: { action: "never" } });
    assert.deepEqual(await s.stash.capture(1, URL1, "", "gen-1", true), { action: "new" });
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "gen-1", false), { action: "new" });
    assert.equal((await s.stash.peek(1))?.username, "alice");
    assert.deepEqual(await s.stash.capture(1, URL1, "alice", "another", false), { action: "same" });
  });

  it("never() lists the captured page and drops the login", async () => {
    const s = setup();
    await assert.rejects(s.stash.never(1), { message: "no_pending_save" });
    await s.stash.capture(1, URL1, "alice", "pw-1", false);
    assert.deepEqual(await s.stash.never(1), { deviceState: "BAUG" });
    assert.deepEqual(s.calls.at(-1), ["setNeverSave", { url: URL1, on: true }]);
    assert.equal(await s.stash.peek(1), null);
  });

  it("as_new saves a second login next to a sensitive one without an MP; never writes over it", async () => {
    const s = setup({ decision: { action: "update", vault_id: V, item_id: I, sensitive: true } });
    await s.stash.capture(1, URL1, "alice", "pw-2", false);
    const r = await s.stash.commit(1, "as_new");
    assert.equal(r.done, "saved");
    assert.deepEqual(s.calls.filter(([m]) => m !== "findForSave" && m !== "match").map(([m]) => m), ["saveLogin"]);
  });

  it("as_new writes nothing when the login is already saved as typed", async () => {
    const s = setup({ decision: { action: "update", vault_id: V, item_id: I, sensitive: false } });
    await s.stash.capture(1, URL1, "alice", "pw-2", false);
    s.setDecision({ action: "same" });
    assert.deepEqual(await s.stash.commit(1, "as_new"), { done: "same" });
    assert.equal(s.calls.some(([m]) => m === "saveLogin"), false);
  });
});
