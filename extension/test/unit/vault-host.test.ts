import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { DeviceKeys, type KeyStore, type StoredKey } from "../../src/offscreen/device-key.js";
import { VaultHost } from "../../src/offscreen/vault-host.js";
import { actionViews, noticeViews } from "../../src/shared/actions.js";
import { FRESH_DEVICE_CHECK, fmtRev, headFacts, parseFirstHead } from "../../src/shared/first-head.js";
import { FAKE_HEAD, IID, VID, fakeWasm } from "./fake-wasm.js";

/** SecretBytes as the worker forwards them (messages.ts, P4A-6). */
const mpOf = (t: string): number[] => Array.from(new TextEncoder().encode(t));

/** An in-memory stand-in for the IndexedDB store. */
export function memStore(): KeyStore & { m: Map<string, StoredKey> } {
  const m = new Map<string, StoredKey>();
  return {
    m,
    get: async (n) => m.get(n),
    put: async (n, v) => {
      m.set(n, v);
    },
    del: async (n) => {
      m.delete(n);
    },
  };
}

function host(opts: { wrongMp?: string; noKey?: boolean; theme?: string | null; themeOffline?: boolean; approvalStates?: readonly string[]; allowKeyless?: boolean; head?: string; headBusy?: boolean } = {}) {
  const { api, log } = fakeWasm(opts);
  const store = memStore();
  const keys = new DeviceKeys(store);
  // This browser's key, made as an enrolment would; unlock waits for it.
  const ready = opts.noKey ? Promise.resolve() : keys.fresh().then(() => keys.commit());
  const deviceKeys = {
    fresh: () => keys.fresh(),
    commit: () => keys.commit(),
    discard: () => keys.discard(),
    active: async () => {
      await ready;
      return keys.active();
    },
  };
  const clipboard: string[] = [];
  const timers: Array<() => void> = [];
  const h = new VaultHost({
    wasm: async () => api,
    send: async () => {
      throw new Error("transport");
    },
    clientHeader: "extension/0.0.0",
    deviceKeys,
    writeClipboard: (t) => {
      clipboard.push(t);
      return true;
    },
    setTimer: (fn) => {
      timers.push(fn);
      return timers.length;
    },
    clearTimer: () => undefined,
    clipboardClearMs: 30_000,
  });
  return { h, log, clipboard, timers, store, ready };
}

describe("VaultHost", () => {
  it("unlocks with the MP as bytes and returns the device state, not keys", async () => {
    const { h, log, ready, store } = host();
    await ready;
    const mp = mpOf("correct horse");
    const r = (await h.handlers["unlock"]!({ mp, deviceState: "AQID" })) as Record<string, unknown>;
    assert.deepEqual(r, { username: "owner", deviceState: "AQID" });
    assert.ok(log.mps[0] instanceof Uint8Array);
    assert.ok(mp.every((b) => b === 0), "P4A-6: the message's copy of the MP is zeroed");
    assert.ok(h.unlocked);
    assert.deepEqual(log.keys[0]!.publicKey, store.m.get("active")!.publicKey, "signs with the stored device key");
  });

  it("theme: the session's account theme; setTheme commits it (data-model §2.9) and returns the new device state", async () => {
    const { h, log, ready } = host({ theme: "graphite" });
    await ready;
    await assert.rejects(h.handlers["theme"]!({}), { message: "locked" });
    await h.handlers["unlock"]!({ mp: mpOf("correct horse"), deviceState: "AQID" });
    assert.deepEqual(await h.handlers["theme"]!({}), { theme: "graphite" });
    assert.deepEqual(await h.handlers["setTheme"]!({ theme: "signal" }), { changed: true, deviceState: "AQID" });
    assert.deepEqual(await h.handlers["theme"]!({}), { theme: "signal" });
    assert.deepEqual(await h.handlers["setTheme"]!({ theme: "signal" }), { changed: false, deviceState: "AQID" });
    await assert.rejects(h.handlers["setTheme"]!({ theme: "dark" }), { message: "unknown_value" });
    await assert.rejects(h.handlers["setTheme"]!({ theme: "signal", x: 1 }), { message: "bad_request" });
    assert.deepEqual(log.calls.filter((c) => c.startsWith("setTheme")), ["setTheme:signal", "setTheme:signal"]);
  });

  it("theme: null while the vault doesn't know it yet (before the first sync), so the worker keeps its cache", async () => {
    const { h, ready } = host({ theme: null });
    await ready;
    await h.handlers["unlock"]!({ mp: mpOf("correct horse"), deviceState: "AQID" });
    assert.deepEqual(await h.handlers["theme"]!({}), { theme: null });
  });

  it("setTheme offline: the binding's error comes back, nothing changes", async () => {
    const { h, ready } = host({ theme: "graphite", themeOffline: true });
    await ready;
    await h.handlers["unlock"]!({ mp: mpOf("correct horse"), deviceState: "AQID" });
    await assert.rejects(h.handlers["setTheme"]!({ theme: "signal" }), { message: "transport" });
    assert.deepEqual(await h.handlers["theme"]!({}), { theme: "graphite" });
  });

  it("D65B-4: stripLegacyDeviceKey returns the old-kind state without its seed, null for any other", async () => {
    const { h } = host();
    const b64 = (b: number[]): string => Buffer.from(b).toString("base64");
    assert.deepEqual(await h.handlers["stripLegacyDeviceKey"]!({ deviceState: b64([0xee, 1, 2, 9]) }), { deviceState: b64([0xee, 1, 2]) });
    assert.deepEqual(await h.handlers["stripLegacyDeviceKey"]!({ deviceState: "AQID" }), { deviceState: null });
    await assert.rejects(h.handlers["stripLegacyDeviceKey"]!({ deviceState: b64([0xff]) }), { message: "bad_device_state" });
    await assert.rejects(h.handlers["stripLegacyDeviceKey"]!({ deviceState: "AQID", extra: 1 }), { message: "bad_request" });
  });

  it("without a device key in IndexedDB, unlock asks to set this browser up again (crypto §8.1)", async () => {
    const { h, log } = host({ noKey: true });
    const mp = mpOf("correct horse");
    await assert.rejects(h.handlers["unlock"]!({ mp, deviceState: "AQID" }), { message: "reenrol_required" });
    assert.ok(mp.every((b) => b === 0));
    assert.deepEqual(log.calls, [], "the binding isn't called");
  });

  it("enrolment makes a fresh key; it becomes the device key only when the enrolment finishes", async () => {
    const { h, log, ready, store } = host();
    await ready;
    const old = store.m.get("active")!;
    await h.handlers["enrolBegin"]!({ username: "u", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: "AQID" });
    assert.ok(store.m.has("pending"));
    assert.notDeepEqual(log.keys[0]!.publicKey, old.publicKey, "a fresh key");
    await h.handlers["enrolCancel"]!({});
    await new Promise((r) => setTimeout(r, 0));
    assert.ok(!store.m.has("pending"), "a cancelled enrolment's key is dropped");
    assert.equal(store.m.get("active"), old, "the current key keeps working");
    await h.handlers["enrolBegin"]!({ username: "u", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null });
    await h.handlers["enrolFinish"]!({ credentialJson: "{}" });
    assert.deepEqual(store.m.get("active")!.publicKey, log.keys[1]!.publicKey);
    assert.ok(!store.m.has("pending"));
  });

  // Audit run 2, D105 (h) (crypto §5.3): a fresh device can't tell an old signed state from the
  // current one, so the enrolment's result carries the head it verified first for the done screen.
  it("audit2: a fresh enrolment's result carries the first verified head, the writer named and cleaned; a carried-over one has none", async () => {
    const { h, log } = host();
    await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null });
    const f = (await h.handlers["enrolFinish"]!({ credentialJson: "{}" })) as Record<string, unknown>;
    assert.deepEqual(f["firstHead"], { seq: 12345, createdAtMs: 1_795_000_000_000, writerDevice: "Laptop~", userKeyEpoch: 3 });
    assert.deepEqual(parseFirstHead(f["firstHead"]), f["firstHead"], "as the worker and the setup tab read it");
    assert.ok(log.cleaned.includes("Laptop"), "the server's name went through the core's cleaner");
    assert.equal(f["username"], "owner");
    // A re-enrolment in the same profile carried its state over: the core has no first head.
    await h.handlers["lock"]!({});
    await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: "AQID" });
    const again = (await h.handlers["enrolFinish"]!({ credentialJson: "{}" })) as Record<string, unknown>;
    assert.equal(again["firstHead"], null);
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: true, enrolling: false });
  });

  it("audit2: a keyless enrolment carries the head too; a writer that isn't listed shows by its id; a head that can't be read never fails the enrolment", async () => {
    const k = host({ approvalStates: ["approved"], head: JSON.stringify({ ...FAKE_HEAD, writer_device_id: "Z29uZWdvbmVnb25lZ29uZQ" }) });
    const b = (await k.h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null })) as Record<string, string>;
    const id = (JSON.parse(b["approvalJson"]!) as { approval_id: string }).approval_id;
    await k.h.handlers["enrolApprovalState"]!({ approvalId: id });
    const f = (await k.h.handlers["enrolFinishApproved"]!({ approvalId: id })) as Record<string, unknown>;
    assert.deepEqual(f["firstHead"], { seq: 12345, createdAtMs: 1_795_000_000_000, writerDevice: "Z29uZWdvbmVnb25lZ29uZQ", userKeyEpoch: 3 });
    for (const o of [{ head: "not json" }, { head: JSON.stringify({ ...FAKE_HEAD, seq: -1 }) }, { headBusy: true }]) {
      const { h } = host(o);
      await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null });
      const r = (await h.handlers["enrolFinish"]!({ credentialJson: "{}" })) as Record<string, unknown>;
      assert.equal(r["firstHead"], null);
      assert.equal(r["username"], "owner");
      assert.ok(h.unlocked);
    }
  });

  it("audit2: the done screen's facts are the head's change, time, writer device and key epoch, under the check line", () => {
    const head = { seq: 12345, createdAtMs: 1_795_000_000_000, writerDevice: "Laptop", userKeyEpoch: 3 };
    assert.deepEqual(headFacts(head), [
      ["Change", "12 345"],
      ["Made at", "2026-11-18 11:06 UTC"],
      ["By device", "Laptop"],
      ["Key epoch", "3"],
    ]);
    assert.deepEqual([0, 999, 1000, 1234567].map(fmtRev), ["0", "999", "1 000", "1 234 567"]);
    assert.equal(headFacts({ ...head, createdAtMs: Number.MAX_SAFE_INTEGER })[1]![1], String(Number.MAX_SAFE_INTEGER), "a time no date holds is shown as it is");
    assert.match(FRESH_DEVICE_CHECK, /^The server sent the account's latest signed state\. Check it matches what you expect \(the last change you remember making\)\. If it looks older, the server may be serving an old copy: sign this browser out .* and find out why before you use it\.$/);
    for (const bad of [null, undefined, {}, { ...head, extra: 1 }, { ...head, seq: "1" }, { ...head, writerDevice: "" }, { ...head, userKeyEpoch: -1 }]) assert.equal(parseFirstHead(bad), null);
  });

  it("passes the binding's error code through", async () => {
    const { h } = host({ wrongMp: "nope" });
    await assert.rejects(h.handlers["unlock"]!({ mp: mpOf("nope"), deviceState: "AQID" }), { message: "invalid_credentials" });
    assert.ok(!h.unlocked);
  });

  it("refuses bad params", async () => {
    const { h } = host();
    await assert.rejects(h.handlers["unlock"]!({ mp: [], deviceState: "AQID" }), { message: "bad_request" });
    await assert.rejects(h.handlers["unlock"]!({ mp: "a string", deviceState: "AQID" }), { message: "bad_request" });
    await assert.rejects(h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "AQID", extra: 1 }), { message: "bad_request" });
    await assert.rejects(h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "!!" }), { message: "bad_request" });
  });

  it("needs a session for vault calls", async () => {
    const { h } = host();
    await assert.rejects(h.handlers["match"]!({ url: "https://login.example/", topUrl: null }), { message: "locked" });
  });

  it("match/search/totp return validated JSON", async () => {
    const { h } = host();
    await h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "AQID" });
    const m = (await h.handlers["match"]!({ url: "https://login.example/", topUrl: null })) as { matches: unknown[] };
    assert.equal(m.matches.length, 1);
    const s = (await h.handlers["search"]!({ query: "ex" })) as unknown[];
    assert.equal(s.length, 1);
    assert.deepEqual(await h.handlers["totp"]!({ vaultId: VID, itemId: IID }), { code: "123456", period: 30, remaining_s: 12 });
  });

  it("copy writes the clipboard here, never returns the value, and clears after the timer", async () => {
    const { h, clipboard, timers } = host();
    await h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "AQID" });
    const r = await h.handlers["copy"]!({ vaultId: VID, itemId: IID, field: "password" });
    assert.deepEqual(r, { clearInMs: 30_000 });
    assert.deepEqual(clipboard, ["synthetic-pw"]);
    timers[0]!();
    assert.deepEqual(clipboard, ["synthetic-pw", ""]);
  });

  it("lock clears a pending clipboard, ends the session and frees it", async () => {
    const { h, clipboard, log } = host();
    await h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "AQID" });
    await h.handlers["copy"]!({ vaultId: VID, itemId: IID, field: "username" });
    await h.handlers["lock"]!({});
    assert.deepEqual(clipboard, ["alice", ""]);
    assert.equal(log.locked, 1);
    assert.equal(log.freed, 1);
    assert.ok(!h.unlocked);
  });

  it("enrols: begin shows the fingerprint and ceremony, finish unlocks", async () => {
    const { h } = host();
    const b = (await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge on Linux", mp: mpOf("x"), previousDeviceState: null })) as Record<string, string>;
    assert.equal(b["fingerprint"], "1a2b 3c4d 5e6f 7a8b");
    assert.ok(JSON.parse(b["ceremonyJson"]!));
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: false, enrolling: true });
    const f = (await h.handlers["enrolFinish"]!({ credentialJson: "{}" })) as Record<string, string>;
    assert.equal(f["username"], "owner");
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: true, enrolling: false });
    await assert.rejects(h.handlers["enrolFinish"]!({ credentialJson: "{}" }), { message: "no_enrolment" });
  });

  it("keyless account (crypto §26.4): begin returns the approval, no ceremony; polls; finishes once approved", async () => {
    const { h, log } = host({ approvalStates: ["waiting", "approved"] });
    const b = (await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge on Linux", mp: mpOf("x"), previousDeviceState: null })) as Record<string, string | null>;
    assert.equal(b["ceremonyJson"], "");
    const id = `${"A".repeat(21)}1`;
    assert.deepEqual(JSON.parse(b["approvalJson"]!), { approval_id: id, code: "ABCD-EFGH", expires_at: 4_000_000_000_000, fingerprint: "1a2b 3c4d 5e6f 7a8b" });
    // The YubiKey path is refused for it (the binding's `approval_required`).
    await assert.rejects(h.handlers["enrolFinish"]!({ credentialJson: "{}" }), { message: "approval_required" });
    await assert.rejects(h.handlers["enrolApprovalState"]!({}), { message: "bad_request" });
    assert.equal(await h.handlers["enrolApprovalState"]!({ approvalId: id }), "waiting");
    assert.equal(await h.handlers["enrolApprovalState"]!({ approvalId: id }), "approved");
    const f = (await h.handlers["enrolFinishApproved"]!({ approvalId: id })) as Record<string, string>;
    assert.equal(f["username"], "owner");
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: true, enrolling: false });
    assert.deepEqual(log.calls, ["enrol.begin", "approvalState", "approvalState", "finishApproved"]);
    await assert.rejects(h.handlers["enrolApprovalState"]!({ approvalId: id }), { message: "no_enrolment" });
    await assert.rejects(h.handlers["enrolFinishApproved"]!({ approvalId: id }), { message: "no_enrolment" });
  });

  it("two setup tabs: the replaced tab can't poll, finish or cancel the newer enrolment", async () => {
    const { h, log } = host({ approvalStates: ["approved"] });
    const begin = () => h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null }) as Promise<Record<string, string>>;
    const first = (JSON.parse((await begin())["approvalJson"]!) as { approval_id: string }).approval_id;
    const second = (JSON.parse((await begin())["approvalJson"]!) as { approval_id: string }).approval_id;
    assert.notEqual(first, second);
    await assert.rejects(h.handlers["enrolApprovalState"]!({ approvalId: first }), { message: "enrolment_replaced" });
    await assert.rejects(h.handlers["enrolFinishApproved"]!({ approvalId: first }), { message: "enrolment_replaced" });
    assert.deepEqual(await h.handlers["enrolCancel"]!({ approvalId: first }), { kept: true });
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: false, enrolling: true });
    assert.ok(!log.calls.includes("approvalState") && !log.calls.includes("finishApproved"));
    assert.equal(await h.handlers["enrolApprovalState"]!({ approvalId: second }), "approved");
    const f = (await h.handlers["enrolFinishApproved"]!({ approvalId: second })) as Record<string, string>;
    assert.equal(f["username"], "owner");
  });

  it("cancel by approval id drops its own enrolment; a plain cancel drops any", async () => {
    const { h } = host({ approvalStates: ["waiting"] });
    const b = (await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null })) as Record<string, string>;
    const id = (JSON.parse(b["approvalJson"]!) as { approval_id: string }).approval_id;
    assert.deepEqual(await h.handlers["enrolCancel"]!({ approvalId: id }), { kept: false });
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: false, enrolling: false });
    await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null });
    assert.deepEqual(await h.handlers["enrolCancel"]!({}), { kept: false });
    assert.deepEqual(await h.handlers["status"]!({}), { unlocked: false, enrolling: false });
    await assert.rejects(h.handlers["enrolCancel"]!({ approvalId: "short" }), { message: "bad_request" });
  });

  it("keyed account: no approval in the begin answer", async () => {
    const { h } = host();
    const b = (await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: null })) as Record<string, string | null>;
    assert.equal(b["approvalJson"], null);
    await assert.rejects(h.handlers["enrolApprovalState"]!({ extra: 1 }), { message: "bad_request" });
  });

  it("actions: none and no request in a build without keyless mode; open ones only otherwise (read-only)", async () => {
    const strict = host();
    await strict.h.handlers["unlock"]!({ deviceState: "AQID", mp: mpOf("x") });
    assert.deepEqual(await strict.h.handlers["actions"]!({}), { actions: [], notices: [] });
    assert.ok(!strict.log.calls.includes("actions"));
    assert.ok(!strict.log.calls.includes("actionNotices"));
    const k = host({ allowKeyless: true });
    await assert.rejects(k.h.handlers["actions"]!({}), { message: "locked" });
    await k.h.handlers["unlock"]!({ deviceState: "AQID", mp: mpOf("x") });
    const r = (await k.h.handlers["actions"]!({})) as { actions: Array<Record<string, unknown>>; notices: Array<Record<string, unknown>> };
    assert.equal(r.actions.length, 1);
    // D95: the server's text went through the WASM's cleanDisplayText (the fake marks it with "~").
    assert.equal(r.actions[0]!["kind"], "revoke~");
    assert.equal(r.actions[0]!["startedByName"], "Laptop~");
    assert.ok(k.log.cleaned.includes("Laptop"));
    // IP-9 L7: the ended actions worth a notice, as the core picked them (another reason is dropped).
    assert.equal(r.notices.length, 1);
    assert.equal(r.notices[0]!["endReason"], "key_added");
    assert.equal(r.notices[0]!["kind"], "mp_change~");
    // What the popup gets through the worker (a JSON message) passes its shape check.
    const sent = JSON.parse(JSON.stringify(r)) as { actions: unknown; notices: unknown };
    assert.deepEqual(actionViews(sent.actions), r.actions);
    assert.deepEqual(noticeViews(sent.notices), r.notices);
  });

  it("P4B-1: a re-enrolment hands the stored state to Enrolment.begin", async () => {
    const { h, log } = host();
    await h.handlers["enrolBegin"]!({ username: "owner", deviceName: "Edge", mp: mpOf("x"), previousDeviceState: "AQID" });
    assert.deepEqual(log.calls, ["enrol.begin+previous"]);
  });

  it("P4A-5 (regression): clipboardClear clears a pending copy at once, with no network call", async () => {
    const { h, clipboard } = host();
    await h.handlers["unlock"]!({ mp: mpOf("x"), deviceState: "AQID" });
    await h.handlers["copy"]!({ vaultId: VID, itemId: IID, field: "password" });
    await h.handlers["clipboardClear"]!({});
    assert.deepEqual(clipboard, ["synthetic-pw", ""]);
    // Nothing pending: the owner's own clipboard is left alone.
    await h.handlers["clipboardClear"]!({});
    assert.deepEqual(clipboard, ["synthetic-pw", ""]);
  });
});
