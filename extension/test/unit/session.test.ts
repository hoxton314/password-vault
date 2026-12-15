import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { type SessionState, badgeFor, initialState, isWipe, mirrorOf, parseMirror, transition } from "../../src/background/session.js";

const locked: SessionState = { name: "locked", reason: null };

describe("initialState", () => {
  it("no device → no_device", () => {
    assert.deepEqual(initialState(false, null, false), { name: "no_device" });
    assert.deepEqual(initialState(false, { state: "unlocked", username: "u", since: 1 }, true), { name: "no_device" });
  });
  it("an unlocked mirror survives a worker restart only with a live offscreen document", () => {
    const m = { state: "unlocked" as const, username: "owner", since: 5 };
    assert.deepEqual(initialState(true, m, true), { name: "unlocked", username: "owner", since: 5 });
    assert.deepEqual(initialState(true, m, false), { name: "locked", reason: "offscreen_gone" });
  });
  it("an interrupted unlock is locked", () => {
    assert.equal(initialState(true, { state: "unlocking", username: null, since: 0 }, true).name, "locked");
  });
});

describe("transition", () => {
  it("runs the unlock path", () => {
    const s1 = transition(locked, { type: "unlock_start" }, true);
    assert.deepEqual(s1, { name: "unlocking" });
    const s2 = transition(s1!, { type: "unlock_ok", username: "owner", now: 9 }, true);
    assert.deepEqual(s2, { name: "unlocked", username: "owner", since: 9 });
    assert.deepEqual(transition(s1!, { type: "unlock_failed" }, true), locked);
  });
  it("refuses events that don't fit", () => {
    assert.equal(transition(locked, { type: "unlock_ok", username: "u", now: 1 }, true), null);
    assert.equal(transition({ name: "unlocked", username: "u", since: 1 }, { type: "unlock_start" }, true), null);
    assert.equal(transition(locked, { type: "enrolled", username: "u", now: 1 }, true), null);
    assert.equal(transition({ name: "no_device" }, { type: "unlock_start" }, false), null);
  });
  it("enrolment goes straight to unlocked", () => {
    assert.deepEqual(transition({ name: "no_device" }, { type: "enrolled", username: "u", now: 2 }, true), { name: "unlocked", username: "u", since: 2 });
    // P4B-1: setting this browser up again goes from locked straight to unlocked; never from elsewhere.
    assert.deepEqual(transition(locked, { type: "reenrolled", username: "u", now: 3 }, true), { name: "unlocked", username: "u", since: 3 });
    assert.equal(transition({ name: "no_device" }, { type: "reenrolled", username: "u", now: 3 }, true), null);
  });
  it("lock works from anywhere and keeps the reason", () => {
    for (const s of [locked, { name: "unlocking" } as SessionState, { name: "unlocked", username: "u", since: 1 } as SessionState]) {
      assert.deepEqual(transition(s, { type: "lock", reason: "idle" }, true), { name: "locked", reason: "idle" });
    }
    assert.deepEqual(transition({ name: "unlocked", username: "u", since: 1 }, { type: "lock", reason: "user" }, false), { name: "no_device" });
    assert.deepEqual(transition(locked, { type: "device_removed" }, true), { name: "no_device" });
  });
});

describe("mirror and wipe", () => {
  it("the mirror holds no secrets and is cleared when locked", () => {
    assert.equal(mirrorOf(locked), null);
    assert.equal(mirrorOf({ name: "no_device" }), null);
    const m = mirrorOf({ name: "unlocked", username: "owner", since: 3 });
    assert.deepEqual(m, { state: "unlocked", username: "owner", since: 3 });
    assert.deepEqual(Object.keys(m!).sort(), ["since", "state", "username"]);
    assert.deepEqual(parseMirror(m), m);
    assert.equal(parseMirror({ ...m, token: "pvs1.x" }), null);
  });
  it("leaving unlocked/unlocking wipes", () => {
    assert.ok(isWipe({ name: "unlocked", username: "u", since: 1 }, { name: "locked", reason: "idle" }));
    assert.ok(isWipe({ name: "unlocking" }, locked));
    assert.ok(!isWipe(locked, { name: "unlocking" }));
    assert.ok(!isWipe(locked, { name: "locked", reason: "user" }));
  });
  it("badge shows the alert first", () => {
    assert.equal(badgeFor({ name: "unlocked", username: "u", since: 1 }, "server_ip_mismatch").text, "!");
    assert.equal(badgeFor(locked, null).text, "off");
    assert.equal(badgeFor({ name: "unlocked", username: "u", since: 1 }, null).text, "");
  });
});
