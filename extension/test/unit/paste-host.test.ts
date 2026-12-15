// D72 Paste, the standalone service in the offscreen document (src/offscreen/paste-host.ts): start
// (root, first list without notifications), the socket nudges (live list → notifications, auto-copy),
// the polling fallback (15 s), the rollback alert without a lock, needs-reset, and the popup's requests.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { Verdict } from "../../src/background/ip-check.js";
import { type Notice, POLL_MS, PasteHost } from "../../src/offscreen/paste-host.js";
import { parseWsEvent } from "../../src/offscreen/paste-socket.js";
import { DEFAULT_SETTINGS, type IsLive, type PasteSettings } from "../../src/shared/paste.js";
import { FakeClock, FakeSocket, type FakePaste, T0, fakeIsLive, fakePasteSession, paste, settle } from "./paste-fakes.js";

const OWN_BLOB = "blob:chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/";

function rig(
  list: FakePaste[],
  o: { verdict?: Verdict; settings?: Partial<PasteSettings>; root?: NonNullable<Parameters<typeof fakePasteSession>[1]>["root"]; uploadFails?: string; listGate?: () => Promise<void>; maxLifetimeS?: number } = {},
) {
  const clock = new FakeClock();
  const { session, log } = fakePasteSession(list, {
    ...(o.root ? { root: o.root } : {}),
    ...(o.uploadFails ? { uploadFails: o.uploadFails } : {}),
    ...(o.listGate ? { listGate: o.listGate } : {}),
    ...(o.maxLifetimeS !== undefined ? { maxLifetimeS: o.maxLifetimeS } : {}),
  });
  const thumbs: string[] = [];
  const sockets: FakeSocket[] = [];
  const notices: Notice[] = [];
  const copies: Array<{ text: string; secret: boolean }> = [];
  const liveCalls: Array<Parameters<IsLive>> = [];
  const worker = { changed: 0, persisted: 0, alerts: [] as string[], gone: 0, nudges: 0 };
  const blobs = new Map<string, Uint8Array>();
  let settings: PasteSettings = { ...DEFAULT_SETTINGS, ...o.settings };
  const host = new PasteHost({
    worker: {
      verdict: async () => o.verdict ?? "ok",
      changed: () => worker.changed++,
      notify: (n) => notices.push(n),
      persist: () => worker.persisted++,
      alert: (c) => worker.alerts.push(c),
      sessionGone: () => worker.gone++,
      vaultNudge: () => worker.nudges++,
    },
    copy: (text, secret) => {
      copies.push({ text, secret });
      return { clearInMs: secret ? 30_000 : null };
    },
    openSocket: (url) => {
      const f = new FakeSocket(url);
      sockets.push(f);
      return f;
    },
    wsUrl: (n) => `wss://vault.example.com/v1/ws?n=${n}`,
    parseWs: parseWsEvent,
    isLive: fakeIsLive(liveCalls),
    settled: async () => true,
    settings: () => settings,
    setTimer: clock.setTimer,
    clearTimer: clock.clearTimer,
    now: () => clock.now,
    random: () => 0.5,
    nonce: () => "nonce0000000000001",
    blob: {
      create: (bytes, type) => {
        const url = `${OWN_BLOB}${String(blobs.size).padStart(36, "0")}#${type}`;
        blobs.set(url, bytes.slice());
        return url;
      },
      revoke: (url) => void blobs.delete(url),
      read: async (url) => {
        const b = blobs.get(url);
        if (!b) throw new Error("gone");
        return b.slice();
      },
    },
    ownBlobPrefix: OWN_BLOB,
    thumb: async (_bytes, type) => {
      thumbs.push(type);
      return "data:image/png;base64,AAAA";
    },
  });
  return {
    host,
    clock,
    log,
    sockets,
    notices,
    copies,
    liveCalls,
    worker,
    blobs,
    session,
    thumbs,
    set: (s: Partial<PasteSettings>) => {
      settings = { ...settings, ...s };
    },
  };
}

/** Starts, lets the socket open and authenticate. */
async function started(r: ReturnType<typeof rig>): Promise<FakeSocket> {
  r.host.start(r.session);
  await settle();
  const sock = r.sockets.at(-1)!;
  sock.opened();
  await settle();
  sock.receive({ t: "ready", seq: 1, token_expires_at: r.clock.now + 300_000 });
  await settle();
  return sock;
}

describe("paste service: start (paste.md §3, crypto §23.5)", () => {
  it("creates or opens the root, lists once (no notifications, no auto-copy), then opens the socket", async () => {
    const list = [paste(1), paste(2, { target: "me" })];
    const r = rig(list, { root: "missing", settings: { notifications: true, autoCopy: true } });
    const sock = await started(r);
    assert.deepEqual(r.log.calls.slice(0, 3), ["pasteRootStatus", "ensurePasteRoot", "listPastes"]);
    assert.ok(r.worker.persisted >= 2, "the device state (root HWM) is persisted");
    assert.equal(r.host.state, "ready");
    assert.equal(r.host.live, true);
    assert.deepEqual(sock.sent, [JSON.stringify({ t: "auth", token: "pvs1synthetic" })]);
    assert.deepEqual(r.notices, [], "what came while locked only shows in the list");
    assert.deepEqual(r.copies, []);
    const v = r.host.view() as { entries: unknown[]; max_file_bytes: number; mode: string };
    assert.equal(v.entries.length, 2);
    assert.equal(v.max_file_bytes, 1_000);
    assert.equal(v.mode, "standalone");
  });

  it("a rolled-back root raises the alert and keeps pastes off, without a lock", async () => {
    const r = rig([], { root: "paste_root_rollback" });
    r.host.start(r.session);
    await settle();
    assert.equal(r.host.state, "rollback_detected");
    assert.deepEqual(r.worker.alerts, ["paste_root_rollback"]);
    assert.equal(r.worker.gone, 0);
    assert.equal(r.sockets.length, 0);
    await assert.rejects(r.host.handlers["paste.send"]!({ draft: "{}", text: "x", fileUrl: null }), /paste_rollback_detected/);
  });

  it("needs a reset when the root is sealed to an older key; a reset starts over", async () => {
    const r = rig([paste(1)], { root: "needs_reset" });
    r.host.start(r.session);
    await settle();
    assert.equal(r.host.state, "needs_reset");
    assert.equal(r.sockets.length, 0);
    await r.host.handlers["paste.reset"]!({});
    assert.ok(r.log.calls.includes("resetPasteRoot"));
  });

  it("retries an unavailable server with back-off", async () => {
    const r = rig([], { root: "transport" });
    r.host.start(r.session);
    await settle();
    assert.equal(r.host.state, "unavailable");
    assert.deepEqual(r.clock.pending(), [1_000]);
  });
});

describe("paste service: arrivals (§5.2, §5.3)", () => {
  it("a socket nudge lists live: notifications for this device (no content), auto-copy of the newest text", async () => {
    const list = [paste(1)];
    const r = rig(list, { settings: { notifications: true, autoCopy: true } });
    const sock = await started(r);
    list.push(paste(2, { text: "hello there" }), paste(3, { target: "other" }), paste(4, { fromThisDevice: true }));
    sock.receive({ t: "paste", seq: 5 });
    await settle();
    assert.deepEqual(r.notices.map((n) => n.pasteId), [paste(2).id]);
    assert.ok(!r.notices[0]!.message.includes("hello"));
    assert.equal(r.notices[0]!.message, "Paste from Laptop · text, 11 B", "the sender's name from paste-devices");
    assert.deepEqual(r.copies, [{ text: "hello there", secret: false }]);
  });

  it("a nudge with an old seq lists nothing", async () => {
    const r = rig([paste(1)], { settings: { notifications: true } });
    const sock = await started(r);
    const before = r.log.calls.filter((c) => c === "listPastes").length;
    sock.receive({ t: "paste", seq: 1 });
    await settle();
    assert.equal(r.log.calls.filter((c) => c === "listPastes").length, before);
  });

  it("auto-copy takes a one-time paste targeted here and copies it with the 30 s clear when Secret", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, { settings: { autoCopy: true } });
    const sock = await started(r);
    list.push(paste(2, { oneTime: true, opened: false, target: "me", secret: true, text: "synthetic-otp" }));
    sock.receive({ t: "paste", seq: 9 });
    await settle();
    assert.ok(r.log.calls.includes("takePaste"));
    assert.deepEqual(r.copies, [{ text: "synthetic-otp", secret: true }]);
  });

  it("never auto-copies an untargeted one-time paste, a reconnect's catch-up or with the setting off", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, { settings: { autoCopy: true, notifications: true } });
    const sock = await started(r);
    list.push(paste(2, { oneTime: true, opened: false }));
    sock.receive({ t: "paste", seq: 9 });
    await settle();
    assert.deepEqual(r.copies, []);
    assert.equal(r.notices.length, 1, "it still notifies");
    // A reconnect (a new `ready`) lists as catch-up: the list only (D105 (b)).
    list.push(paste(3));
    sock.receive({ t: "ready", seq: 10, token_expires_at: r.clock.now + 300_000 });
    await settle();
    assert.deepEqual(r.copies, []);
    assert.equal(r.notices.length, 1);
    r.set({ autoCopy: false });
    list.push(paste(4));
    sock.receive({ t: "paste", seq: 11 });
    await settle();
    assert.deepEqual(r.copies, []);
  });

  it("debounces a vault nudge 2 s and hands it to the worker's sync", async () => {
    const r = rig([]);
    const sock = await started(r);
    sock.receive({ t: "vault" });
    sock.receive({ t: "vault" });
    await r.clock.advance(1_999);
    assert.equal(r.worker.nudges, 0);
    await r.clock.advance(1);
    assert.equal(r.worker.nudges, 1);
  });

  it("4403 on the socket tells the worker the session is gone", async () => {
    const r = rig([]);
    const sock = await started(r);
    sock.closed(4403);
    await settle();
    assert.equal(r.worker.gone, 1);
  });
});

// Audit run 2, finding `extension/offscreen/paste-host:listOnce:server-withheld-or-replayed-paste-
// auto-applied-as-live` (D105 (b), TM-R55; paste.md §5.3 "Live"). The server decides what a list
// holds and when it nudges, so neither says a paste was just sent.
describe("paste service: audit run 2, only live arrivals are notified or copied (D105 (b))", () => {
  const on = { settings: { notifications: true, autoCopy: true } };
  const ids = (r: ReturnType<typeof rig>): string[] => (r.host.view() as { entries: Array<{ paste_id: string }> }).entries.map((e) => e.paste_id);

  it("audit2: a paste the server withheld across the lock and serves later with a nudge is listed, not applied", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, on);
    const sock = await started(r);
    // Made a minute before this unlock (the sender's sealed time), held back, then nudged as new.
    list.push(paste(2, { text: "held back", clientCreatedAt: T0 - 60_000 }));
    sock.receive({ t: "paste", seq: 5 });
    await settle();
    assert.deepEqual(ids(r), [paste(2).id], "it is in the list");
    assert.equal(r.notices.length, 0, "no notification");
    assert.equal(r.copies.length, 0, "no copy");
    assert.deepEqual(r.liveCalls.at(-1), [true, false, T0 - 60_000, T0, T0], "the core's rule got the nudge, the sender's time, the unlock start and now");
    // One made now is applied.
    list.push(paste(3, { text: "just sent" }));
    sock.receive({ t: "paste", seq: 6 });
    await settle();
    assert.deepEqual(r.notices.map((n) => n.pasteId), [paste(3).id]);
    assert.deepEqual(r.copies, [{ text: "just sent", secret: false }]);
  });

  it("audit2: a paste served again after the server left it out of a list is not new (the seen set only grows)", async () => {
    const replayed = paste(2, { text: "seen before" });
    const list: FakePaste[] = [paste(1), replayed];
    const r = rig(list, on);
    const sock = await started(r);
    // The server leaves it out of the next list (as if deleted, taken or expired)...
    list.splice(1, 1);
    await r.host.handlers["paste.list"]!({ refresh: true });
    assert.deepEqual(ids(r), [paste(1).id]);
    // ...and serves it again with a nudge.
    list.push(replayed);
    sock.receive({ t: "paste", seq: 7 });
    await settle();
    assert.deepEqual(ids(r), [paste(1).id, replayed.id], "listed again");
    assert.deepEqual(r.notices, [], "seen in this unlock: no notification");
    assert.deepEqual(r.copies, [], "and no copy");
    assert.ok(r.liveCalls.some((c) => c[0] && c[1]), "the rule was told it had been seen");
  });

  it("audit2: a paste first seen in a quiet list (a refresh, a reconnect) counts as seen when a nudge follows", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, on);
    const sock = await started(r);
    list.push(paste(2));
    await r.host.handlers["paste.list"]!({ refresh: true });
    sock.receive({ t: "paste", seq: 8 });
    await settle();
    assert.deepEqual(ids(r), [paste(2).id]);
    assert.deepEqual(r.notices, []);
    assert.deepEqual(r.copies, []);
  });

  it("audit2: a paste older than the live window by this device's clock, or without a sender time, is listed only", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, on);
    const sock = await started(r);
    // 2.5 minutes pass (the clock only; the socket stays as it is).
    r.clock.now += 150_000;
    // Made inside this unlock, delivered 2.5 minutes later.
    list.push(paste(2, { clientCreatedAt: T0 + 1_000 }), paste(3, { clientCreatedAt: null }));
    sock.receive({ t: "paste", seq: 5 });
    await settle();
    assert.deepEqual(ids(r).sort(), [paste(2).id, paste(3).id]);
    assert.equal(r.notices.length, 0);
    assert.equal(r.copies.length, 0);
    list.push(paste(4, { text: "fresh", clientCreatedAt: r.clock.now - 2_000 }));
    sock.receive({ t: "paste", seq: 6 });
    await settle();
    assert.deepEqual(r.copies, [{ text: "fresh", secret: false }]);
  });

  it("audit2: a paste sent from this browser counts as seen; a new unlock starts a new seen set and unlock time", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, on);
    const sock = await started(r);
    await r.host.handlers["paste.send"]!({ draft: JSON.stringify({ secret: false, once: false, file: null }), text: "from here", fileUrl: null });
    await settle();
    sock.receive({ t: "paste", seq: 9 });
    await settle();
    assert.ok(r.liveCalls.every((c) => !c[0] || c[1]), "nothing of this browser's own send reached the rule as unseen through a nudge");
    r.host.stop();
    await r.clock.advance(50_000);
    r.liveCalls.length = 0;
    const again = await started(r);
    list.push(paste(5, { text: "after the second unlock", clientCreatedAt: r.clock.now }));
    again.receive({ t: "paste", seq: 12 });
    await settle();
    assert.deepEqual(r.liveCalls.at(-1)?.slice(3), [T0 + 50_000, T0 + 50_000], "the unlock start is this unlock's");
    assert.deepEqual(r.copies, [{ text: "after the second unlock", secret: false }]);
  });
});

describe("paste service: polling fallback (§3, api §18.6)", () => {
  it("polls GET /v1/pastes every 15 s when the handshake's IP can't be checked; a poll only lists (D105 (b))", async () => {
    const list = [paste(1)];
    const r = rig(list, { verdict: "no_ip", settings: { notifications: true, autoCopy: true } });
    r.host.start(r.session);
    await settle();
    const sock = r.sockets.at(-1)!;
    sock.opened();
    await settle();
    assert.deepEqual(sock.sent, [], "no token on an unchecked socket");
    assert.deepEqual(r.clock.pending(), [POLL_MS]);
    list.push(paste(2));
    assert.equal(await r.clock.next(), POLL_MS);
    assert.equal((r.host.view() as { entries: unknown[] }).entries.length, 2, "the poll's paste is in the list");
    assert.deepEqual(r.notices, [], "a poll is not a nudge: no notification");
    assert.deepEqual(r.copies, [], "a poll is catch-up: never auto-copied");
    assert.deepEqual(r.clock.pending(), [POLL_MS], "and polls again");
    assert.equal((r.host.view() as { polling: boolean }).polling, true);
    r.host.stop();
    assert.deepEqual(r.clock.pending(), [], "lock stops it");
  });
});

describe("paste service: requests", () => {
  it("send: text through preparePaste (wiped), upload, the auto-Secret note; a failed upload drops the sealed paste", async () => {
    const list: FakePaste[] = [];
    const r = rig(list);
    await started(r);
    const out = (await r.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: null, secret: false }), text: "synthetic-vault-pw", fileUrl: null })) as { auto_secret: boolean };
    assert.equal(out.auto_secret, true);
    const d = JSON.parse(r.log.drafts[0]!.draft) as { max_file_bytes: number };
    assert.equal(d.max_file_bytes, 1_000, "the server's limit goes into the draft");
    const failing: FakePaste[] = [];
    const fails = rig(failing, { uploadFails: "transport" });
    await started(fails);
    await assert.rejects(fails.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: null }), text: "hello", fileUrl: null }), /transport/);
    assert.ok(fails.log.calls.includes("dropPreparedPaste"), "nothing sealed is kept after a failed send");
    assert.deepEqual(failing, []);
  });

  it("D90: under the server's lifetime cap a default 'never' is clamped, a chosen one refused, and Keep forever too", async () => {
    const cap = 366 * 86_400;
    const r = rig([], { maxLifetimeS: cap });
    await started(r);
    assert.equal((r.host.view() as { max_lifetime_s: number | null }).max_lifetime_s, cap);
    await r.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: null, lifetime_ms: null, lifetime_chosen: false }), text: "a", fileUrl: null });
    const d = JSON.parse(r.log.drafts[0]!.draft) as { lifetime_ms: number };
    assert.equal(d.lifetime_ms, 30 * 86_400_000, "the longest offered choice");
    await assert.rejects(
      r.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: null, lifetime_ms: null, lifetime_chosen: true }), text: "b", fileUrl: null }),
      /paste_lifetime_cap/,
    );
    assert.equal(r.log.drafts.length, 1, "nothing sealed for the refused one");
    await assert.rejects(r.host.handlers["paste.expiry"]!({ pasteId: paste(1).id, lifetime: "never" }), /paste_lifetime_cap/);
    const none = rig([]);
    await started(none);
    assert.equal((none.host.view() as { max_lifetime_s: number | null }).max_lifetime_s, null);
  });

  it("send: a file only from an own blob: URL, refused above the limit", async () => {
    const r = rig([]);
    await started(r);
    await assert.rejects(r.host.handlers["paste.send"]!({ draft: "{}", text: null, fileUrl: "https://evil.test/x" }), /bad_request/);
    const big = r.blobs.size;
    const url = `${OWN_BLOB}${"f".repeat(36)}`;
    r.blobs.set(url, new Uint8Array(1_001));
    await assert.rejects(r.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: { name: "a", mime: "b" } }), text: null, fileUrl: url }), /paste_file_too_large/);
    r.blobs.set(url, new Uint8Array(5));
    await r.host.handlers["paste.send"]!({ draft: JSON.stringify({ file: { name: "a", mime: "b" } }), text: null, fileUrl: url });
    assert.equal(r.log.drafts.length, 1);
    assert.equal(big, 0);
  });

  it("copy: a waiting one-time paste is taken first; Secret copies get the clear, plain ones don't", async () => {
    const list = [paste(1, { secret: true }), paste(2, { oneTime: true, opened: false }), paste(3)];
    const r = rig(list);
    await started(r);
    assert.deepEqual(await r.host.handlers["paste.copy"]!({ pasteId: paste(1).id }), { clearInMs: 30_000 });
    assert.deepEqual(await r.host.handlers["paste.copy"]!({ pasteId: paste(3).id }), { clearInMs: null });
    await r.host.handlers["paste.copy"]!({ pasteId: paste(2).id });
    assert.ok(r.log.calls.includes("takePaste"));
    assert.deepEqual(r.copies.map((c) => c.text), ["text 1", "text 3", "text 2"]);
    await assert.rejects(r.host.handlers["paste.copy"]!({ pasteId: paste(9).id }), /paste_unknown/);
  });

  it("text: Secret only with reveal", async () => {
    const r = rig([paste(1, { secret: true })]);
    await started(r);
    await assert.rejects(r.host.handlers["paste.text"]!({ pasteId: paste(1).id, reveal: false }), /reveal_required/);
    assert.deepEqual(await r.host.handlers["paste.text"]!({ pasteId: paste(1).id, reveal: true }), { text: "text 1", secret: true });
  });

  it("preview: a still thumbnail only for a sniffed image within the caps (a GIF's screen too); never SVG; kept for the unlock, not a Secret one's", async () => {
    const png = new Uint8Array(33);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52, 0, 0, 0, 4, 0, 0, 0, 3]);
    const svg = new TextEncoder().encode("<svg/>");
    // A GIF whose first frame is small but whose logical screen is 65535 × 65535.
    const gif = new Uint8Array([...new TextEncoder().encode("GIF89a"), 0xff, 0xff, 0xff, 0xff, 0x00, 0, 0, 0x2c, 0, 0, 0, 0, 3, 0, 2, 0, 0]);
    const r = rig([paste(1, { kind: "image", bytes: png }), paste(2, { kind: "image", bytes: svg }), paste(3, { kind: "image", bytes: png, secret: true }), paste(4, { kind: "image", bytes: gif })]);
    await started(r);
    const p = (await r.host.handlers["paste.preview"]!({ pasteId: paste(1).id, reveal: false })) as { thumb: string; width: number; height: number };
    assert.equal(p.thumb, "data:image/png;base64,AAAA");
    assert.deepEqual([p.width, p.height], [4, 3]);
    assert.deepEqual(r.thumbs, ["image/png"], "decoded as the sniffed type");
    await r.host.handlers["paste.preview"]!({ pasteId: paste(1).id, reveal: false });
    assert.equal(r.thumbs.length, 1, "kept: not decoded again");
    assert.deepEqual(await r.host.handlers["paste.preview"]!({ pasteId: paste(2).id, reveal: false }), { thumb: null });
    assert.deepEqual(await r.host.handlers["paste.preview"]!({ pasteId: paste(4).id, reveal: false }), { thumb: null }, "the GIF's logical screen is over the caps");
    await assert.rejects(r.host.handlers["paste.preview"]!({ pasteId: paste(3).id, reveal: false }), /reveal_required/);
    await r.host.handlers["paste.preview"]!({ pasteId: paste(3).id, reveal: true });
    await r.host.handlers["paste.preview"]!({ pasteId: paste(3).id, reveal: true });
    assert.equal(r.thumbs.length, 3, "a Secret image's thumbnail isn't kept");
    assert.ok(r.log.calls.some((c) => c.startsWith("pasteFileStep")), "downloaded step by step");
  });

  it("save: a cleaned name and a short-lived URL", async () => {
    const r = rig([paste(1, { kind: "file", bytes: new Uint8Array([1, 2]) })]);
    await started(r);
    const s = (await r.host.handlers["paste.save"]!({ pasteId: paste(1).id })) as { url: string; name: string };
    assert.equal(s.name, "shot.png");
    assert.equal(r.blobs.size, 1);
    await r.clock.advance(30_000);
    assert.equal(r.blobs.size, 0, "revoked after 30 s at the latest");
  });

  it("lock drops the list and refuses requests", async () => {
    const r = rig([paste(1)]);
    await started(r);
    r.host.stop();
    assert.deepEqual((r.host.view() as { entries: unknown[] }).entries, []);
    await assert.rejects(r.host.handlers["paste.copy"]!({ pasteId: paste(1).id }), /locked/);
  });
});

describe("paste service: lists that overlap (review M3)", () => {
  it("a catch-up list running when a nudge comes: its arrivals stay catch-up; the nudge then lists live once", async () => {
    let gate: (() => void) | null = null;
    let gated = false;
    const list: FakePaste[] = [paste(1)];
    const r = rig(list, {
      settings: { notifications: true, autoCopy: true },
      listGate: () => (gated ? new Promise<void>((res) => (gate = res)) : Promise.resolve()),
    });
    const sock = await started(r);
    // A reconnect's catch-up list starts and hangs; meanwhile paste 2 is on the server already and
    // paste 3 arrives with a nudge.
    gated = true;
    list.push(paste(2, { text: "came while away" }));
    sock.receive({ t: "ready", seq: 5, token_expires_at: r.clock.now + 300_000 });
    await settle();
    list.push(paste(3, { text: "came live" }));
    sock.receive({ t: "paste", seq: 9 });
    await settle();
    gated = false;
    gate!();
    await settle();
    await settle();
    assert.deepEqual(r.copies, [{ text: "came live", secret: false }], "only the live one is auto-copied");
    assert.deepEqual(r.notices.map((n) => n.pasteId), [paste(3).id], "and only the live one is notified (D105 (b))");
  });

  it("a nudge whose seq a completed list already covered lists nothing live", async () => {
    const list: FakePaste[] = [];
    const r = rig(list, { settings: { autoCopy: true } });
    const sock = await started(r);
    list.push(paste(2));
    await r.host.handlers["paste.list"]!({ refresh: true });
    const lists = r.log.calls.filter((c) => c === "listPastes").length;
    sock.receive({ t: "paste", seq: 1 });
    await settle();
    assert.equal(r.log.calls.filter((c) => c === "listPastes").length, lists);
    assert.deepEqual(r.copies, []);
  });

  it("lock and unlock while a list runs: the old list can't clear or feed the new session", async () => {
    let gate: (() => void) | null = null;
    let gated = false;
    const list: FakePaste[] = [paste(1)];
    const r = rig(list, { listGate: () => (gated ? new Promise<void>((res) => (gate = res)) : Promise.resolve()) });
    await started(r);
    gated = true;
    const old = r.host.list("catch_up");
    await settle();
    const hung = gate!;
    r.host.stop();
    gated = false;
    await started(r);
    const fresh = (r.host.view() as { entries: unknown[] }).entries.length;
    hung();
    await old.catch(() => undefined);
    await settle();
    assert.equal((r.host.view() as { entries: unknown[] }).entries.length, fresh, "the new session's list stands");
    // The new session lists normally afterwards (its `listing` wasn't cleared or left stuck).
    list.push(paste(2));
    await r.host.handlers["paste.list"]!({ refresh: true });
    assert.equal((r.host.view() as { entries: unknown[] }).entries.length, 2);
  });
});
