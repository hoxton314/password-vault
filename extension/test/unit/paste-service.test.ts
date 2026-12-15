// D72 Paste in the service worker (src/background/paste.ts): the popup's requests in paired mode map
// onto the desktop app's `paste_*` kinds (paste.md §8.5; crates/pvault-daemon/src/nm/pastes.rs), the
// standalone ones go to the offscreen document; context menus; notifications (§5.2).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { MENU, PasteService, type PasteMode, pairedSendFields, parseNoticeId } from "../../src/background/paste.js";
import type { ComposerWire } from "../../src/shared/messages.js";
import { parsePageRequest } from "../../src/shared/messages.js";
import { DEFAULT_SETTINGS, newComposer, setSecret } from "../../src/shared/paste.js";

const PID = "cGFzdGVwYXN0ZXBhc3RlMQ";

function rig(mode: PasteMode, o: { unlocked?: boolean; stored?: unknown; replies?: Record<string, unknown> } = {}) {
  const paired: Array<{ type: string; fields: Record<string, unknown> }> = [];
  const offscreen: Array<{ method: string; params: unknown }> = [];
  const shown: Array<{ id: string; message: string; buttons: readonly string[] }> = [];
  const cleared: string[] = [];
  const badges: Array<[number, string | null]> = [];
  let stored = o.stored;
  let popups = 0;
  const pushed: unknown[] = [];
  const svc = new PasteService({
    mode: () => mode,
    unlocked: () => o.unlocked ?? true,
    offscreen: async (method, params) => {
      offscreen.push({ method, params });
      return o.replies?.[method] ?? { ok: method };
    },
    pushSettings: async (s) => void pushed.push(s),
    paired: async (type, fields) => {
      paired.push({ type, fields });
      return o.replies?.[type] ?? {};
    },
    settingsStore: { get: async () => stored, set: async (v) => void (stored = v) },
    notifications: {
      show: async (id, _t, message, buttons) => void shown.push({ id, message, buttons }),
      clear: async (id) => void cleared.push(id),
      ids: async () => shown.map((s) => s.id),
    },
    openPopup: async () => void popups++,
    setTabBadge: async (tabId, text) => void badges.push([tabId, text]),
    tabBadge: async (tabId) => (tabId === 4 ? "1" : null),
    setTimer: (fn) => {
      fn();
      return 0;
    },
  });
  return { svc, paired, offscreen, shown, cleared, badges, pushed, popups: () => popups, stored: () => stored };
}

const wire = (c = newComposer(DEFAULT_SETTINGS)): ComposerWire => ({ ...c });
const req = (m: Record<string, unknown>) => {
  const r = parsePageRequest(m);
  assert.ok(r, JSON.stringify(m));
  return r;
};

describe("paste requests, paired mode (§8.5)", () => {
  it("maps list/get/take/pin/expiry/delete onto paste_* with the daemon's field names", async () => {
    const r = rig("paired", { replies: { paste_list: { state: "ready", live: true, seq: 3, max_file_bytes: 9, entries: [] } } });
    assert.deepEqual(await r.svc.handlePage(req({ type: "paste.list", refresh: true })), { state: "ready", live: true, seq: 3, max_file_bytes: 9, entries: [], mode: "paired" });
    await r.svc.handlePage(req({ type: "paste.take", pasteId: PID }));
    await r.svc.handlePage(req({ type: "paste.pin", pasteId: PID, pinned: true }));
    await r.svc.handlePage(req({ type: "paste.expiry", pasteId: PID, lifetime: "never" }));
    await r.svc.handlePage(req({ type: "paste.delete", pasteId: PID }));
    assert.deepEqual(r.paired, [
      { type: "paste_list", fields: {} },
      { type: "paste_take", fields: { paste_id: PID } },
      { type: "paste_pin", fields: { paste_id: PID, pinned: true } },
      { type: "paste_expiry", fields: { paste_id: PID, lifetime: "never" } },
      { type: "paste_delete", fields: { paste_id: PID } },
    ]);
    assert.deepEqual(r.offscreen, [], "nothing runs in the offscreen document paired");
  });

  it("devices for targets and sender names: paste_devices (api §18.5a)", async () => {
    const r = rig("paired", { replies: { paste_devices: { device_id: PID, devices: [] } } });
    assert.deepEqual(await r.svc.handlePage(req({ type: "paste.devices" })), { device_id: PID, devices: [] });
    assert.deepEqual(r.paired, [{ type: "paste_devices", fields: {} }]);
    const st = rig("standalone");
    await st.svc.handlePage(req({ type: "paste.devices" }));
    assert.deepEqual(st.offscreen, [{ method: "paste.devices", params: {} }]);
  });

  it("text on an explicit click: paste_get with reveal; validated", async () => {
    const r = rig("paired", { replies: { paste_get: { paste_id: PID, text: "hello", secret: true } } });
    assert.deepEqual(await r.svc.handlePage(req({ type: "paste.text", pasteId: PID, reveal: true })), { text: "hello", secret: true });
    assert.deepEqual(r.paired[0], { type: "paste_get", fields: { paste_id: PID, reveal: true } });
    const bad = rig("paired", { replies: { paste_get: { text: 5 } } });
    await assert.rejects(bad.svc.handlePage(req({ type: "paste.text", pasteId: PID, reveal: false })), /bad_daemon_output/);
  });

  it("copy: the one value the desktop app returned goes through the extension's copy path; a waiting one-time paste is taken first", async () => {
    const r = rig("paired", { replies: { paste_get: { paste_id: PID, text: "synthetic", secret: true } } });
    await r.svc.handlePage(req({ type: "paste.copy", pasteId: PID, take: true }));
    assert.deepEqual(r.paired.map((p) => p.type), ["paste_take", "paste_get"]);
    assert.deepEqual(r.paired[1]!.fields, { paste_id: PID, reveal: true });
    assert.deepEqual(r.offscreen, [{ method: "copyPaste", params: { text: "synthetic", secret: true } }]);
  });

  it("send: paste_send with lifetime only when chosen; the composer's pin follows as paste_pin", async () => {
    const r = rig("paired", { replies: { paste_send: { paste: { paste_id: PID }, auto_secret: false }, paste_pin: { paste_id: PID, pinned: true } } });
    const c = { ...setSecret(newComposer(DEFAULT_SETTINGS), true), pinned: true, title: " Wi-Fi " };
    const out = await r.svc.handlePage(req({ type: "paste.send", text: "pw", fileUrl: null, fileName: null, fileMime: null, composer: wire(c) }));
    assert.deepEqual(r.paired[0], { type: "paste_send", fields: { secret: true, once: true, text: "pw", lifetime: "10m", title: "Wi-Fi" } });
    assert.deepEqual(r.paired[1], { type: "paste_pin", fields: { paste_id: PID, pinned: true } });
    assert.deepEqual(out, { paste: { paste_id: PID, pinned: true }, auto_secret: false });
    assert.deepEqual(pairedSendFields(newComposer(DEFAULT_SETTINGS), "x", null), { secret: false, once: false, text: "x" }, "the device default lifetime: not sent");
    assert.deepEqual(pairedSendFields({ ...newComposer(DEFAULT_SETTINGS), target: PID }, "x", null), { secret: false, once: false, target: PID, text: "x" }, "Send to <device>");
    assert.deepEqual(pairedSendFields(newComposer(DEFAULT_SETTINGS), "", "https://x.test/"), { secret: false, once: false, page_url: "https://x.test/" });
  });

  it("files, previews, save and reset are for the desktop app when paired", async () => {
    const r = rig("paired");
    const url = "blob:chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/12345678-1234-1234-1234-123456789abc";
    await assert.rejects(r.svc.handlePage(req({ type: "paste.send", text: null, fileUrl: url, fileName: "a", fileMime: "b", composer: wire() })), /not_available_paired/);
    for (const m of [{ type: "paste.preview", pasteId: PID, reveal: false }, { type: "paste.save", pasteId: PID }, { type: "paste.reset" }]) {
      await assert.rejects(r.svc.handlePage(req(m)), /not_available_paired/, m.type);
    }
    assert.deepEqual(r.paired, []);
  });

  it("raises no notification paired (the desktop app does)", async () => {
    const r = rig("paired", { stored: { notifications: true, autoCopy: false, defaultLifetime: "7d" } });
    await r.svc.notify({ pasteId: PID, message: "Paste from x · text", canCopy: true });
    assert.equal(r.shown.length, 0);
  });

  it("everything is refused while locked", async () => {
    const r = rig("paired", { unlocked: false });
    await assert.rejects(r.svc.handlePage(req({ type: "paste.list", refresh: true })), /locked/);
  });
});

describe("paste requests, standalone (§8.6)", () => {
  it("forwards to the offscreen document; a send carries the WASM draft built from the composer", async () => {
    const r = rig("standalone");
    await r.svc.handlePage(req({ type: "paste.list", refresh: true }));
    await r.svc.handlePage(req({ type: "paste.send", text: "hello", fileUrl: null, fileName: null, fileMime: null, composer: wire() }));
    assert.equal(r.offscreen[0]!.method, "paste.list");
    const send = r.offscreen[1]!;
    assert.equal(send.method, "paste.send");
    const p = send.params as { draft: string; text: string; fileUrl: null };
    assert.equal(p.text, "hello");
    const d = JSON.parse(p.draft) as Record<string, unknown>;
    assert.deepEqual([d["auto_secret"], d["lifetime_ms"], d["source"]], [true, 7 * 86_400_000, "typed"]);
  });

  it("settings: stored in storage.local, malformed = defaults, pushed to the offscreen document", async () => {
    const r = rig("standalone", { stored: "garbage" });
    assert.deepEqual(await r.svc.handlePage(req({ type: "paste.settings" })), { settings: DEFAULT_SETTINGS, mode: "standalone" });
    const next = { notifications: true, autoCopy: true, defaultLifetime: "1h" };
    await r.svc.handlePage(req({ type: "paste.setSettings", settings: next }));
    assert.deepEqual(r.stored(), next);
    assert.deepEqual(r.pushed, [next]);
  });

  it("notifications: only with the setting on, sender and kind only, Copy and Open; Copy copies, Open opens the popup", async () => {
    const r = rig("standalone", { stored: { notifications: false, autoCopy: false, defaultLifetime: "7d" } });
    await r.svc.notify({ pasteId: PID, message: "Paste from another device · text, 5 B", canCopy: true });
    assert.equal(r.shown.length, 0, "off by default");
    await r.svc.handlePage(req({ type: "paste.setSettings", settings: { notifications: true, autoCopy: false, defaultLifetime: "7d" } }));
    await r.svc.notify({ pasteId: PID, message: "Paste from another device · text, 5 B", canCopy: true });
    await r.svc.notify({ pasteId: "b3RoZXJvdGhlcm90aGVyMQ", message: "Paste from another device · file, 2.1 MB", canCopy: false });
    assert.deepEqual(r.shown.map((s) => s.buttons), [["Copy", "Open"], ["Open"]]);
    assert.deepEqual(parseNoticeId(r.shown[0]!.id), { pasteId: PID, copy: true });
    await r.svc.onNotificationButton(r.shown[0]!.id, 0);
    assert.deepEqual(r.offscreen.at(-1), { method: "paste.copy", params: { pasteId: PID } });
    await r.svc.onNotificationButton(r.shown[1]!.id, 0);
    assert.equal(r.popups(), 1);
    await r.svc.onNotificationClicked(r.shown[0]!.id);
    assert.equal(r.popups(), 2);
    await r.svc.onNotificationClicked("someone-else");
    assert.equal(r.popups(), 2);
    await r.svc.onLock();
    assert.ok(r.cleared.includes(r.shown[1]!.id));
  });
});

describe("paste context menus (§4)", () => {
  it("sends the selection, the link or the page with the device defaults; a mark on the tab, no content", async () => {
    const r = rig("standalone");
    await r.svc.onMenu({ menuItemId: MENU.selection, selectionText: "some words", linkUrl: undefined, pageUrl: "https://a.test/", tabId: 4 });
    await r.svc.onMenu({ menuItemId: MENU.link, selectionText: undefined, linkUrl: "https://b.test/x", pageUrl: "https://a.test/", tabId: 4 });
    await r.svc.onMenu({ menuItemId: MENU.page, selectionText: undefined, linkUrl: undefined, pageUrl: "https://a.test/p", tabId: 4 });
    const sends = r.offscreen.map((o) => o.params as { draft: string; text: string });
    assert.deepEqual(sends.map((s) => s.text), ["some words", "https://b.test/x", ""]);
    const page = JSON.parse(sends[2]!.draft) as Record<string, unknown>;
    assert.deepEqual([page["source"], page["page_url"]], ["page", "https://a.test/p"]);
    assert.deepEqual(r.badges, [[4, "✓"], [4, "1"], [4, "✓"], [4, "1"], [4, "✓"], [4, "1"]], "the tab's own badge comes back");
  });

  it("paired: paste_send with page_url; locked: opens the popup and sends nothing", async () => {
    const r = rig("paired");
    await r.svc.onMenu({ menuItemId: MENU.page, selectionText: undefined, linkUrl: undefined, pageUrl: "https://a.test/p", tabId: 1 });
    assert.deepEqual(r.paired[0], { type: "paste_send", fields: { secret: false, once: false, page_url: "https://a.test/p" } });
    const l = rig("standalone", { unlocked: false });
    await l.svc.onMenu({ menuItemId: MENU.selection, selectionText: "x", linkUrl: undefined, pageUrl: "https://a.test/", tabId: 1 });
    assert.equal(l.popups(), 1);
    assert.deepEqual(l.offscreen, []);
  });
});

describe("paste page messages", () => {
  it("parse strictly", () => {
    const c = wire();
    assert.ok(parsePageRequest({ type: "paste.send", text: "x", fileUrl: null, fileName: null, fileMime: null, composer: c }));
    assert.equal(parsePageRequest({ type: "paste.send", text: "x", fileUrl: "blob:chrome-extension://ponmlkjihgfedcbaponmlkjihgfedcba/12345678-1234-1234-1234-123456789abc", fileName: "a", fileMime: "b", composer: c }), null, "text or file, not both");
    assert.equal(parsePageRequest({ type: "paste.send", text: null, fileUrl: "https://evil.test/x", fileName: "a", fileMime: "b", composer: c }), null);
    assert.equal(parsePageRequest({ type: "paste.send", text: "x", fileUrl: null, fileName: null, fileMime: null, composer: { ...c, lifetime: "2y" } }), null);
    assert.equal(parsePageRequest({ type: "paste.copy", pasteId: PID }), null);
    assert.equal(parsePageRequest({ type: "paste.send", text: "x", fileUrl: null, fileName: null, fileMime: null, composer: { ...c, target: "not an id" } }), null);
    assert.equal(parsePageRequest({ type: "paste.expiry", pasteId: PID, lifetime: 5 }), null);
    assert.equal(parsePageRequest({ type: "paste.revoke", url: "https://x" }), null);
    assert.equal(parsePageRequest({ type: "paste.setSettings", settings: { notifications: true } }), null);
  });
});
