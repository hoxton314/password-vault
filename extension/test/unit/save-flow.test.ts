import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Port, Sender } from "../../src/platform/index.js";
import { SaveFlow, captureAllowed, isNotifyPort, type RpcLike } from "../../src/background/save.js";
import type { SessionStateName } from "../../src/shared/messages.js";
import { CodeError } from "../../src/shared/port-rpc.js";


const OWN = { id: "abcdefghijklmnopabcdefghijklmnop", origin: "chrome-extension://abcdefghijklmnopabcdefghijklmnop" };

function sender(o: Partial<Sender>): Sender {
  return { id: OWN.id, origin: undefined, url: undefined, tabId: undefined, tabUrl: undefined, frameId: undefined, documentId: undefined, documentLifecycle: undefined, ...o };
}

function content(o: { frameId?: number; url?: string; topUrl?: string; tabId?: number; documentId?: string } = {}) {
  return {
    kind: "content" as const,
    tabId: o.tabId ?? 5,
    frameId: o.frameId ?? 0,
    documentId: o.documentId ?? "DOC1",
    url: o.url ?? "https://login.example.test/signin",
    topUrl: o.topUrl ?? "https://login.example.test/signin",
  };
}

function setup(initial: SessionStateName = "unlocked") {
  let state: SessionStateName = initial;
  const rpcCalls: Array<[string, unknown]> = [];
  const replies: Record<string, unknown> = {
    "save.capture": { action: "new" },
    "save.peek": { host: "login.example.test", username: "alice", action: "new", generated: false, sensitive: false },
    "save.commit": { done: "saved", deviceState: "AQID" },
    "save.count": 1,
    lock: null,
    "save.dismiss": null,
    copyText: { clearInMs: 30_000 },
  };
  let delayCapture = 0;
  let captureDone = false;
  const rpc: RpcLike = {
    call: async (m, p) => {
      rpcCalls.push([m, p]);
      if (m === "save.capture" && delayCapture) {
        await new Promise((r) => setTimeout(r, delayCapture));
        captureDone = true;
      }
      if (m === "save.peek" && delayCapture && !captureDone) return null;
      return replies[m];
    },
  };
  let alive = true;
  const docMessages: Array<[number, string, unknown]> = [];
  const frameMessages: Array<[number, number, unknown]> = [];
  const persisted: unknown[] = [];
  const alarms: number[] = [];
  const badges: Array<[number, string | null]> = [];
  const iconCalls: unknown[][] = [];
  let locks = 0;
  let docReply: (doc: string, m: unknown) => unknown = () => ({ ok: true });
  let tokenN = 0;
  let flow: SaveFlow;
  let now = 1_000;
  const vaultCalls: Array<[string, unknown]> = [];
  const vaultReplies: Record<string, unknown> = { neverSave: { never: false }, match: { matches: [], siblings: [], context_warning: null }, setNeverSave: { changed: true, deviceState: "BAUG" } };
  const stored: unknown[] = [];
  flow = new SaveFlow({
    vault: async (m, p) => {
      if (state !== "unlocked") throw new CodeError("locked");
      vaultCalls.push([m, p]);
      const r = vaultReplies[m];
      if (r instanceof Error) throw r;
      return r;
    },
    storeMissed: async (l) => void stored.push(l),
    missedChanged: () => undefined,
    ready: async () => undefined,
    state: () => state,
    offscreen: async () => rpc,
    offscreenIfAlive: async () => (alive ? rpc : null),
    setTabBadge: async (tabId, text) => void badges.push([tabId, text]),
    lockNow: async () => {
      locks++;
      state = "locked";
    },
    persistDeviceState: async (d) => void persisted.push(d),
    activeTab: async () => ({ tabId: 5, url: "https://login.example.test/signup" }),
    sendToDocument: async (tabId, doc, m) => {
      docMessages.push([tabId, doc, m]);
      return docReply(doc, m);
    },
    sendToFrame: async (tabId, frameId, m) => {
      frameMessages.push([tabId, frameId, m]);
      // The top frame answers a ping by introducing itself.
      await flow.handleContent({ type: "content.savePending" }, content({ tabId, documentId: "DOC2", url: "https://login.example.test/signup" }));
      return { ok: true };
    },
    scheduleExpiryCheck: (ms) => void alarms.push(ms),
    afterSave: (...a) => void iconCalls.push(a),
    random: () => (++tokenN).toString(16).padStart(32, "0"),
    now: () => now,
  });
  return {
    vaultCalls,
    vaultReplies,
    stored,
    setNow: (n: number) => (now = n),
    flow,
    rpcCalls,
    replies,
    docMessages,
    frameMessages,
    persisted,
    alarms,
    badges,
    iconCalls,
    get locks() {
      return locks;
    },
    setState: (s: SessionStateName) => (state = s),
    setDelayCapture: (ms: number) => (delayCapture = ms),
    setAlive: (a: boolean) => (alive = a),
    setDocReply: (f: (doc: string, m: unknown) => unknown) => (docReply = f),
  };
}

function fakePort(s: Partial<Sender>) {
  const sent: unknown[] = [];
  let onMsg: (m: unknown) => void = () => undefined;
  let disconnected = false;
  const port: Port = {
    name: "pvault-notify",
    sender: sender(s),
    post: (m) => void sent.push(m),
    onMessage: (fn) => void (onMsg = fn),
    onDisconnect: () => undefined,
    disconnect: () => void (disconnected = true),
  };
  return {
    port,
    sent,
    get disconnected() {
      return disconnected;
    },
    async send(m: unknown) {
      onMsg(m);
      await new Promise((r) => setTimeout(r, 5));
    },
  };
}

describe("save flow (service worker)", () => {
  it("captures from the top frame and same-origin frames only", () => {
    assert.ok(captureAllowed({ frameId: 0, url: "https://a.test/", topUrl: undefined }));
    assert.ok(captureAllowed({ frameId: 3, url: "https://a.test/f", topUrl: "https://a.test/" }));
    assert.ok(!captureAllowed({ frameId: 3, url: "https://auth.b.test/", topUrl: "https://a.test/" }));
    assert.ok(!captureAllowed({ frameId: 3, url: "https://a.test/", topUrl: undefined }));
    assert.ok(!captureAllowed({ frameId: 3, url: "http://a.test/", topUrl: "https://a.test/" }));
  });

  it("knows the notify port only from our own notify.html in a tab", () => {
    const ok = { url: "chrome-extension://dynamicid/notify.html", tabId: 1, frameId: 2, documentId: "D" };
    assert.ok(isNotifyPort("pvault-notify", sender(ok), OWN));
    assert.ok(!isNotifyPort("pvault-inline", sender(ok), OWN));
    assert.ok(!isNotifyPort("pvault-notify", sender({ ...ok, id: "other" }), OWN));
    assert.ok(!isNotifyPort("pvault-notify", sender({ ...ok, url: "chrome-extension://x/popup.html" }), OWN));
    assert.ok(!isNotifyPort("pvault-notify", sender({ ...ok, url: "https://evil.test/notify.html" }), OWN));
    assert.ok(!isNotifyPort("pvault-notify", sender({ ...ok, tabId: undefined }), OWN));
  });

  it("sends the capture to the stash with the browser-set URL and returns only the action", async () => {
    const t = setup();
    const r = await t.flow.handleContent({ type: "content.saveCapture", username: "alice", password: "pw" }, content());
    assert.deepEqual(r, { action: "new" });
    assert.deepEqual(t.rpcCalls[0], ["save.capture", { tabId: 5, url: "https://login.example.test/signin", username: "alice", password: "pw", generated: false, top: true }]);
  });

  it("ignores cross-origin frames and devices that aren't set up", async () => {
    const t = setup();
    assert.deepEqual(
      await t.flow.handleContent({ type: "content.saveCapture", username: "a", password: "p" }, content({ frameId: 2, url: "https://auth.other.test/" })),
      { action: "ignored" },
    );
    t.setState("no_device");
    assert.deepEqual(await t.flow.handleContent({ type: "content.saveCapture", username: "a", password: "p" }, content()), { action: "ignored" });
    assert.equal(t.rpcCalls.length, 0);
  });

  it("F3 (§11.7): identity capture from the top frame and same-origin frames only, https, unlocked", async () => {
    const t = setup();
    t.replies["idsave.capture"] = { kind: "new" };
    const req = { type: "content.identityCapture" as const, record: { groups: [] }, group: 0, typed: [{ field: 0, value: "x", option_text: "", filled: false }] };
    const top = content({ url: "https://login.example.test/checkout" });
    assert.deepEqual(await t.flow.identityCapture(req, top), { action: "pending" });
    assert.equal(t.rpcCalls.filter(([m]) => m === "idsave.capture").length, 1);
    // A cross-origin frame: ignored, nothing reaches the stash.
    assert.deepEqual(await t.flow.identityCapture(req, content({ frameId: 2, url: "https://pay.other.test/frame", topUrl: "https://login.example.test/checkout" })), { action: "ignored" });
    // A same-origin frame: captured.
    assert.deepEqual(await t.flow.identityCapture(req, content({ frameId: 2, url: "https://login.example.test/frame", topUrl: "https://login.example.test/checkout" })), { action: "pending" });
    // http, or locked: ignored.
    assert.deepEqual(await t.flow.identityCapture(req, content({ url: "http://login.example.test/checkout" })), { action: "ignored" });
    t.setState("locked");
    assert.deepEqual(await t.flow.identityCapture(req, top), { action: "ignored" });
    assert.equal(t.rpcCalls.filter(([m]) => m === "idsave.capture").length, 2);
  });

  it("C3 (regression): a capture while locked is dropped, without touching the offscreen document", async () => {
    const t = setup("locked");
    assert.deepEqual(await t.flow.handleContent({ type: "content.saveCapture", username: "a", password: "p" }, content()), { action: "ignored" });
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content()), { show: false });
    await assert.rejects(t.flow.handleContent({ type: "content.saveBarOpen" }, content()), { message: "locked" });
    assert.equal(t.rpcCalls.length, 0);
  });

  it("P4A-3 (regression): the bar shows only on the capture's host; elsewhere popup + tab badge", async () => {
    const t = setup();
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content({ url: "https://other.example.test/" })), { show: false });
    assert.deepEqual(t.badges, [[5, "save"]]);
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content()), { show: true });
    assert.deepEqual(t.badges.at(-1), [5, null]);
  });

  it("P4A-7 (regression): lock disconnects every save bar port and closes the bars", async () => {
    const t = setup();
    const tok = (await t.flow.handleContent({ type: "content.saveBarOpen" }, content())) as { token: string };
    const q = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 9, documentId: "IFR" });
    t.flow.onNotifyPort(q.port);
    await q.send({ type: "notify.hello", token: tok.token, origin: "https://login.example.test" });
    t.flow.onLock();
    assert.ok(q.disconnected);
    assert.deepEqual(t.docMessages.at(-1), [5, "DOC1", { type: "save.barClose" }]);
  });

  it("P4A-9 (regression): a bar token posted in by another origin is refused", async () => {
    const t = setup();
    const tok = (await t.flow.handleContent({ type: "content.saveBarOpen" }, content())) as { token: string };
    const q = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 9, documentId: "IFR" });
    t.flow.onNotifyPort(q.port);
    await q.send({ type: "notify.hello", token: tok.token, origin: "https://evil.example" });
    assert.ok(q.disconnected);
    assert.equal(q.sent.length, 0);
  });

  it("P4A-2/P4B-6: a sensitive update's third wrong MP locks the vault", async () => {
    const t = setup();
    const rpc = { call: async () => Promise.reject(new CodeError("reauth_locked")) };
    const flow = new SaveFlow({
      ready: async () => undefined,
      state: () => "unlocked",
      offscreen: async () => rpc,
      offscreenIfAlive: async () => rpc,
      persistDeviceState: async () => undefined,
      activeTab: async () => ({ tabId: 5, url: "https://login.example.test/" }),
      sendToDocument: async () => undefined,
      sendToFrame: async () => undefined,
      scheduleExpiryCheck: () => undefined,
      setTabBadge: async () => undefined,
      vault: async () => null,
      storeMissed: async () => undefined,
      missedChanged: () => undefined,
      lockNow: async () => {
        locked++;
      },
      random: () => "0".repeat(32),
      now: () => 0,
    });
    let locked = 0;
    await assert.rejects(flow.handlePage({ type: "save.commit", action: "update", mp: [1, 2], vaultId: null }), { message: "reauth_locked" });
    assert.equal(locked, 1);
    void t;
  });

  it("savePending: top frame only, a boolean, nothing when no document", async () => {
    const t = setup();
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content()), { show: true });
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content({ frameId: 1 })), { show: false });
    t.setAlive(false);
    assert.deepEqual(await t.flow.handleContent({ type: "content.savePending" }, content()), { show: false });
  });

  it("savePending waits for a capture still on its way (the next page can be faster)", async () => {
    const t = setup();
    t.setDelayCapture(30);
    const cap = t.flow.handleContent({ type: "content.saveCapture", username: "a", password: "p" }, content());
    const pending = t.flow.handleContent({ type: "content.savePending" }, content({ documentId: "DOC2", url: "https://login.example.test/done" }));
    const [, shown] = await Promise.all([cap, pending]);
    assert.deepEqual(shown, { show: true });
  });

  it("the bar: token → context → Save → persisted, bar closed", async () => {
    const t = setup();
    const tok = (await t.flow.handleContent({ type: "content.saveBarOpen" }, content())) as { token: string };
    const p = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 9, documentId: "IFR" });
    t.flow.onNotifyPort(p.port);
    await p.send({ type: "notify.save" });
    assert.ok(p.disconnected, "nothing before hello");
    const q = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 9, documentId: "IFR" });
    t.flow.onNotifyPort(q.port);
    await q.send({ type: "notify.hello", token: tok.token, origin: "https://login.example.test" });
    assert.deepEqual(q.sent[0], { type: "notify.context", pending: { host: "login.example.test", username: "alice", action: "new", generated: false, sensitive: false } });
    await q.send({ type: "notify.save" });
    assert.deepEqual(t.rpcCalls.at(-1), ["save.commit", { tabId: 5, expect: "new", mp: null, vaultId: null }]);
    assert.deepEqual(q.sent[1], { type: "notify.result", done: "saved" });
    assert.deepEqual(t.persisted, ["AQID"]);
    assert.deepEqual(t.docMessages.at(-1), [5, "DOC1", { type: "save.barClose" }]);
  });

  it("item icons: a committed save offers the saved item and its top page; nothing else does", async () => {
    const V = "dmF1bHQtMDAwMDAwMDAwMQ";
    const I = "aXRlbS0wMDAwMDAwMDAwMQ";
    const t = setup();
    // No target (a frame capture, or an older stash): no capture.
    await t.flow.handlePage({ type: "save.commit", action: "new", mp: null, vaultId: null });
    assert.deepEqual(t.iconCalls, []);
    t.replies["save.commit"] = { done: "saved", deviceState: "AQID", icon: { vaultId: V, itemId: I, pageUrl: "https://login.example.test/signin" } };
    assert.deepEqual(await t.flow.handlePage({ type: "save.commit", action: "new", mp: null, vaultId: null }), { done: "saved" });
    assert.deepEqual(t.iconCalls, [[V, I, "https://login.example.test/signin"]]);
    t.replies["save.commit"] = { done: "same" };
    await t.flow.handlePage({ type: "save.commit", action: "new", mp: null, vaultId: null });
    t.replies["save.commit"] = { done: "updated", deviceState: "AQID", icon: { vaultId: 7, itemId: I, pageUrl: "x" } };
    await t.flow.handlePage({ type: "save.commit", action: "update", mp: null, vaultId: null });
    assert.equal(t.iconCalls.length, 1, "`same` and a malformed target capture nothing");
  });

  it("the bar: a token is single-use and bound to its tab", async () => {
    const t = setup();
    const tok = (await t.flow.handleContent({ type: "content.saveBarOpen" }, content())) as { token: string };
    const other = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 6, frameId: 1, documentId: "X" });
    t.flow.onNotifyPort(other.port);
    await other.send({ type: "notify.hello", token: tok.token, origin: "https://login.example.test" });
    assert.ok(other.disconnected);
    const again = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 1, documentId: "X" });
    t.flow.onNotifyPort(again.port);
    await again.send({ type: "notify.hello", token: tok.token, origin: "https://login.example.test" });
    assert.ok(again.disconnected);
    await assert.rejects(t.flow.handleContent({ type: "content.saveBarOpen" }, content({ frameId: 1 })), { message: "not_top_frame" });
  });

  it("generated fill: pings the top frame, re-checks origin, stashes the value", async () => {
    const t = setup();
    t.setDocReply(() => ({ ok: true, filled: 2 }));
    const r = await t.flow.handlePage({ type: "generated.fill", value: "gen-pw" });
    assert.deepEqual(r, { filled: 2 });
    assert.equal(t.frameMessages.length, 1);
    assert.deepEqual(t.docMessages[0], [5, "DOC2", { type: "generated.apply", origin: "https://login.example.test", password: "gen-pw" }]);
    assert.deepEqual(t.rpcCalls.at(-1), ["save.capture", { tabId: 5, url: "https://login.example.test/signup", username: "", password: "gen-pw", generated: true, top: true }]);
  });

  it("generated fill: refuses when the tab moved to another origin", async () => {
    const t = setup();
    await t.flow.handleContent({ type: "content.savePending" }, content({ url: "https://evil.test/" }));
    await assert.rejects(t.flow.handlePage({ type: "generated.fill", value: "x" }), (e) => e instanceof CodeError && e.code === "page_changed");
    assert.equal(t.docMessages.length, 0);
  });

  it("generated fill/copy need an unlocked vault", async () => {
    const t = setup("locked");
    await assert.rejects(t.flow.handlePage({ type: "generated.fill", value: "x" }), { message: "locked" });
    await assert.rejects(t.flow.handlePage({ type: "generated.copy", value: "x" }), { message: "locked" });
  });

});

describe("logins submitted while locked (form-fill.md §13.1)", () => {
  const SITE = "https://login.example.test/signin?token=x";
  const submit = (t: ReturnType<typeof setup>, url = SITE, fresh = false) =>
    t.flow.handleContent({ type: "content.saveCapture", username: "alice", password: "synthetic-pw", ...(fresh ? { fresh: true as const } : {}) }, content({ url, topUrl: url }));
  const hosts = async (t: ReturnType<typeof setup>): Promise<string[]> => ((await t.flow.handlePage({ type: "save.missed" })) as { hosts: string[] }).hosts;

  it("announces the site after the unlock; only its origin is kept, the page learns nothing", async () => {
    const t = setup("locked");
    assert.deepEqual(await submit(t), { action: "ignored" });
    assert.equal(t.rpcCalls.length, 0, "nothing reaches the offscreen document");
    assert.deepEqual(t.stored.at(-1), [{ origin: "https://login.example.test", fresh: false, at: 1_000, notice: false }]);
    assert.equal(JSON.stringify(t.stored).includes("synthetic-pw") || JSON.stringify(t.stored).includes("alice"), false);
    assert.equal(t.flow.missedCount, 0);
    assert.deepEqual(await hosts(t), [], "nothing while locked");
    t.setState("unlocked");
    await t.flow.resolveMissed();
    assert.equal(t.flow.missedCount, 1);
    assert.deepEqual(await hosts(t), ["login.example.test"]);
    await t.flow.handlePage({ type: "save.missedDismiss", host: "login.example.test" });
    assert.deepEqual(await hosts(t), []);
    assert.equal(t.stored.at(-1), null);
  });

  it("a plain sign-in on a site with a saved login isn't announced; a new password is", async () => {
    const t = setup("locked");
    t.vaultReplies["match"] = { matches: [{}], siblings: [], context_warning: null };
    await submit(t);
    await submit(t, "https://signup.example.test/join", true);
    t.setState("unlocked");
    assert.deepEqual(await hosts(t), ["signup.example.test"]);
  });

  it("not on a 'Never here' host; an older desktop app without the list doesn't stop it", async () => {
    const t = setup("locked");
    await submit(t);
    t.setState("unlocked");
    t.vaultReplies["neverSave"] = { never: true };
    assert.deepEqual(await hosts(t), []);
    const old = setup("locked");
    old.vaultReplies["neverSave"] = new CodeError("unsupported");
    await submit(old);
    old.setState("unlocked");
    assert.deepEqual(await hosts(old), ["login.example.test"]);
  });

  it("a lock ends the announcement, a refused unlock keeps what wasn't announced; it runs out after an hour", async () => {
    const t = setup("locked");
    await submit(t);
    t.flow.onLock();
    await t.flow.keepMissed(false);
    t.setState("unlocked");
    assert.deepEqual(await hosts(t), ["login.example.test"]);
    t.flow.onLock();
    assert.deepEqual(await hosts(t), []);
    t.setState("locked");
    await submit(t);
    t.setNow(1_000 + 60 * 60_000);
    t.setState("unlocked");
    assert.deepEqual(await hosts(t), []);
  });

  it("a later save for the site removes it; at most eight sites, newest first; none without a device", async () => {
    const t = setup("locked");
    for (let i = 0; i < 10; i++) await submit(t, `https://s${i}.example.test/`);
    t.setState("unlocked");
    assert.deepEqual(await hosts(t), [9, 8, 7, 6, 5, 4, 3, 2].map((i) => `s${i}.example.test`));
    t.replies["save.commit"] = { done: "saved", deviceState: "AQID", icon: null, host: "s5.example.test" };
    await t.flow.handlePage({ type: "save.commit", action: "new", mp: null, vaultId: null });
    assert.equal((await hosts(t)).includes("s5.example.test"), false);
    const none = setup("no_device");
    await submit(none);
    assert.deepEqual(none.stored, []);
  });

  it("a restarted worker takes back only well-formed entries", async () => {
    const t = setup("locked");
    await t.flow.restoreMissed([
      { origin: "https://ok.example.test", fresh: true, at: 1_000, notice: true },
      { origin: "https://bad.example.test/path", fresh: true, at: 1_000, notice: false },
      { origin: "javascript:alert(1)", fresh: true, at: 1_000 },
      "x",
    ]);
    assert.equal(t.flow.missedCount, 0, "locked: not announced yet");
    t.setState("unlocked");
    assert.deepEqual(await hosts(t), ["ok.example.test"]);
  });
});

describe("Never here and Save as new (D115)", () => {
  async function bar(t: ReturnType<typeof setup>) {
    const tok = (await t.flow.handleContent({ type: "content.saveBarOpen" }, content())) as { token: string };
    const p = fakePort({ url: "chrome-extension://dyn/notify.html", tabId: 5, frameId: 9, documentId: "IFR" });
    t.flow.onNotifyPort(p.port);
    await p.send({ type: "notify.hello", token: tok.token, origin: "https://login.example.test" });
    return p;
  }

  it("the bar's Never here goes to the stash, persists the commit and closes the bar", async () => {
    const t = setup();
    t.replies["save.never"] = { deviceState: "BAUG" };
    const p = await bar(t);
    await p.send({ type: "notify.never" });
    assert.deepEqual(p.sent.at(-1), { type: "notify.result", done: "never" });
    assert.deepEqual(t.rpcCalls.at(-1), ["save.never", { tabId: 5 }]);
    assert.deepEqual(t.persisted, ["BAUG"]);
    assert.ok(t.docMessages.some(([, , m]) => (m as { type: string }).type === "save.barClose"));
  });

  it("the bar's Save as new commits as_new without an MP", async () => {
    const t = setup();
    const p = await bar(t);
    await p.send({ type: "notify.saveNew" });
    assert.deepEqual(t.rpcCalls.find(([m]) => m === "save.commit"), ["save.commit", { tabId: 5, expect: "as_new", mp: null, vaultId: null }]);
    assert.deepEqual(p.sent.at(-1), { type: "notify.result", done: "saved" });
  });

  it("the popup reads the list for the tab's host and takes the host off it", async () => {
    const t = setup();
    t.vaultReplies["neverSave"] = { never: true };
    assert.deepEqual(await t.flow.handlePage({ type: "never.get" }), { host: "login.example.test", never: true });
    await t.flow.handlePage({ type: "never.set", on: false });
    assert.deepEqual(t.vaultCalls.at(-1), ["setNeverSave", { url: "https://login.example.test/", on: false }]);
    assert.deepEqual(t.persisted, ["BAUG"]);
    t.vaultReplies["setNeverSave"] = new CodeError("too_many");
    await assert.rejects(t.flow.handlePage({ type: "never.set", on: true }), { message: "never_full" });
    t.setState("locked");
    assert.deepEqual(await t.flow.handlePage({ type: "never.get" }), { host: null, never: false });
  });
});
