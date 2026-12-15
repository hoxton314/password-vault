// The Paste page's pure rules (src/paste-logic.ts) and its socket (src/paste-socket.ts), D72,
// docs/spec/paste.md §3–§6, §10, §14, §15. Synthetic data only.

import assert from "node:assert/strict";
import { test } from "node:test";
import { allowedCall } from "../../src/logic.js";
import {
  allowedPasteCall,
  arrivals,
  clampLifetime,
  lifetimesFor,
  autoCopyPick,
  autoPreview,
  badges,
  collapseLines,
  composerProblem,
  DEFAULT_SETTINGS,
  draftJson,
  filterEntries,
  fitThumb,
  forMe,
  imageSize,
  isOpenableLink,
  kindLabel,
  lifetimeLeft,
  linkTarget,
  listCause,
  MASK,
  metaLine,
  newComposer,
  noticeText,
  parseDevices,
  parseFileStep,
  parseList,
  parsePasteText,
  parsePrepared,
  parseSettings,
  parseSummary,
  parseUploadStep,
  type PasteSummary,
  previewSize,
  relativeTime,
  rootStateForError,
  rowActions,
  rowHeading,
  rowPreview,
  safeFileName,
  setLifetime,
  setSecret,
  sizeLabel,
  sniffImage,
  sortEntries,
  targetChoices,
  targetLabel,
  toNotify,
  withEntry,
} from "../../src/paste-logic.js";
import {
  ALIVE_RESET_MS,
  backoffMs,
  CLOSE_NOT_ALLOWED,
  CLOSE_STALE,
  CLOSE_TOKEN_EXPIRED,
  CLOSE_TRY_LATER,
  parseWsEvent,
  POLL_MS,
  PasteSocket,
  READ_DEADLINE_MS,
  type SocketLike,
  type WsEvent,
} from "../../src/paste-socket.js";

const ID = (n: number): string => `p${String(n).padStart(21, "0")}`;
const DEV = (n: number): string => `d${String(n).padStart(21, "0")}`;

function raw(o: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    paste_id: ID(1),
    sender_device_id: DEV(2),
    from_this_device: false,
    target_device_id: null,
    to_this_device: false,
    created_at: 1_000,
    expires_at: null,
    pinned: false,
    one_time: false,
    taken: false,
    state: "opened",
    unreadable: null,
    secret: false,
    kind: "text",
    size: 12,
    title: null,
    file_name: null,
    mime: null,
    preview: "hello world",
    preview_truncated: false,
    page_url: null,
    link: false,
    source: "typed",
    has_file: false,
    sender_name: null,
    target_name: null,
    ...o,
  };
}

function sum(o: Record<string, unknown> = {}): PasteSummary {
  const s = parseSummary(raw(o));
  assert.ok(s);
  return s;
}

const NAMES = new Map([
  [DEV(2), "Laptop"],
  [DEV(3), "Phone"],
]);

// ---- composer (§2, §4) ----------------------------------------------------------------------------

test("lifetime cap (D90 (2)): never only without a cap, no finite choice above it, saved defaults clamped", () => {
  assert.deepEqual(lifetimesFor(null), ["10m", "1h", "1d", "7d", "30d", "never"]);
  assert.deepEqual(lifetimesFor(undefined), ["10m", "1h", "1d", "7d", "30d", "never"]);
  assert.deepEqual(lifetimesFor(366 * 86_400), ["10m", "1h", "1d", "7d", "30d"]);
  assert.deepEqual(lifetimesFor(86_400), ["10m", "1h", "1d"]);
  assert.equal(clampLifetime("never", 366 * 86_400), "30d");
  assert.equal(clampLifetime("30d", 86_400), "1d");
  assert.equal(clampLifetime("7d", null), "7d");
});

test("composer: device defaults, Secret switches one-time and 10 min on, off keeps them", () => {
  const c = newComposer(DEFAULT_SETTINGS);
  assert.deepEqual(
    { secret: c.secret, once: c.once, lifetime: c.lifetime, target: c.target, chosen: c.lifetimeChosen },
    { secret: false, once: false, lifetime: "7d", target: null, chosen: false },
  );
  const s = setSecret(c, true);
  assert.equal(s.once, true);
  assert.equal(s.lifetime, "10m");
  const off = setSecret(s, false);
  assert.equal(off.secret, false);
  assert.equal(off.once, true, "the user changes one-time themself");
  assert.equal(setLifetime(c, "1h").lifetimeChosen, true);
  assert.equal(newComposer({ ...DEFAULT_SETTINGS, defaultLifetime: "30d" }).lifetime, "30d");
});

test("composer: empty, too long and too large are refused before sealing", () => {
  assert.equal(composerProblem("  \n", null, 100), "paste_empty");
  assert.equal(composerProblem("x".repeat(1_000_001), null, 100), "paste_too_long");
  assert.equal(composerProblem("hi", null, 100), null);
  assert.equal(composerProblem("", { size: 101 }, 100), "paste_file_too_large");
  assert.equal(composerProblem("", { size: 0 }, 100), "paste_empty");
  assert.equal(composerProblem("ignored", { size: 100 }, 100), null);
});

test("draft JSON: the core's fields, auto-Secret for text only, title trimmed and capped", () => {
  const c = { ...setSecret(newComposer(DEFAULT_SETTINGS), true), title: `  ${"t".repeat(300)} `, target: DEV(3) };
  const t = JSON.parse(draftJson(c, null, 1000)) as Record<string, unknown>;
  assert.equal(t["auto_secret"], true);
  assert.equal(t["secret"], true);
  assert.equal(t["once"], true);
  assert.equal(t["lifetime_ms"], 600_000);
  assert.equal(t["lifetime_chosen"], true);
  assert.equal(t["target"], DEV(3));
  assert.equal((t["title"] as string).length, 256);
  assert.equal(t["source"], "typed");
  assert.equal(t["page_url"], null);
  const f = JSON.parse(draftJson({ ...newComposer(DEFAULT_SETTINGS), lifetime: "never" }, { name: "a.png", mime: "image/png" }, null)) as Record<string, unknown>;
  assert.equal(f["auto_secret"], false);
  assert.deepEqual(f["file"], { name: "a.png", mime: "image/png" });
  assert.equal(f["lifetime_ms"], null);
  assert.equal(f["title"], null);
});

test("WASM answers: prepared, upload step, file step, text", () => {
  assert.deepEqual(parsePrepared(JSON.stringify({ paste_id: ID(5), auto_secret: true, one_time: true, lifetime_ms: 1 })), { pasteId: ID(5), autoSecret: true });
  assert.equal(parsePrepared("{}"), null);
  assert.deepEqual(parseUploadStep(JSON.stringify({ done: false, sent: 8, total: 16 })), { done: false, sent: 8, total: 16 });
  assert.equal(parseUploadStep(JSON.stringify({ done: true, paste: {} }))?.done, true);
  assert.equal(parseUploadStep("x"), null);
  assert.deepEqual(parseFileStep(JSON.stringify({ done: true, received: 3, total: 3 })), { done: true, received: 3, total: 3 });
  assert.equal(parseFileStep(JSON.stringify({ done: true })), null);
  assert.equal(parsePasteText(JSON.stringify({ paste_id: ID(1), text: "synthetic", secret: false })), "synthetic");
  assert.equal(parsePasteText(JSON.stringify({ text: 3 })), null);
});

// ---- list, masking (§5.1, §6, §15) ---------------------------------------------------------------

test("a Secret summary masks its title, file name, preview and page URL", () => {
  const s = sum({ secret: true, title: "Synthetic title", file_name: "x.txt", preview: "leak", page_url: "https://example.test/", link: true });
  assert.equal(s.title, null);
  assert.equal(s.fileName, null);
  assert.equal(s.preview, null);
  assert.equal(s.pageUrl, null);
  assert.equal(s.link, false);
  assert.ok(!JSON.stringify(s).includes("Synthetic title") && !JSON.stringify(s).includes("x.txt"));
  assert.equal(rowHeading(s, NAMES), "Secret paste");
  assert.equal(rowPreview(s), MASK);
  assert.equal(linkTarget(s), null);
  assert.equal(rowHeading(sum({ secret: true, kind: "image" }), NAMES), "Secret image");
  assert.equal(rowHeading(sum({ secret: true, kind: "file", file_name: "f.bin" }), NAMES), "Secret file");
  assert.equal(rowPreview(sum({ secret: true, kind: "image" })), null);
  // The filter never matches a Secret paste's hidden text or names.
  assert.deepEqual(filterEntries([sum({ secret: true, title: "needle" })], "needle"), []);
});

test("summaries: malformed ones are refused; unknown kinds read as files", () => {
  assert.equal(parseSummary(raw({ paste_id: "bad id!" })), null);
  assert.equal(parseSummary(raw({ state: "weird" })), null);
  assert.equal(parseSummary(raw({ created_at: -1 })), null);
  assert.equal(parseSummary(raw({ pinned: "yes" })), null);
  assert.equal(parseSummary(raw({ title: 5 })), null);
  assert.equal(parseSummary(raw({ kind: "unknown" }))?.kind, "file");
  assert.equal(parseSummary(raw({ state: "unknown" }))?.state, "unreadable");
  assert.equal(parseSummary(null), null);
});

test("list: pinned first, then newest; bad entries dropped; seq kept", () => {
  const l = parseList(
    JSON.stringify({
      seq: 7,
      device_id: DEV(1),
      entries: [raw({ paste_id: ID(1), created_at: 10 }), raw({ paste_id: ID(2), created_at: 30 }), raw({ paste_id: ID(3), created_at: 5, pinned: true }), { nope: 1 }],
    }),
  );
  assert.ok(l);
  assert.equal(l.seq, 7);
  assert.deepEqual(
    l.entries.map((e) => e.pasteId),
    [ID(3), ID(2), ID(1)],
  );
  assert.equal(parseList("{}"), null);
  const moved = withEntry(l.entries, sum({ paste_id: ID(1), created_at: 10, pinned: true }));
  assert.deepEqual(
    moved.map((e) => e.pasteId),
    [ID(1), ID(3), ID(2)],
    "two pinned: the newer first",
  );
  assert.deepEqual(sortEntries([]), []);
});

test("rows: heading, preview, badges, meta, labels", () => {
  const now = 10 * 60_000;
  const s = sum({ created_at: now - 5 * 60_000, expires_at: now + 3 * 3_600_000, size: 1234 });
  assert.equal(rowHeading(s, NAMES), "Text");
  assert.equal(rowHeading(sum({ title: "Note" }), NAMES), "Note");
  assert.equal(rowHeading(sum({ kind: "file", file_name: "a.pdf" }), NAMES), "a.pdf");
  assert.equal(rowHeading(sum({ state: "unreadable" }), NAMES), "Unreadable paste");
  assert.equal(rowHeading(sum({ one_time: true, state: "not_opened", kind: null }), NAMES), "One-time paste from Laptop");
  assert.equal(rowPreview(s), "hello world");
  assert.equal(metaLine(s, NAMES, now), "from Laptop · 5 min ago · text, 1.2 KB · expires in 3 h");
  assert.equal(metaLine(sum({ from_this_device: true }), NAMES, 2_000), "from this device · just now · text, 12 B · never expires");
  assert.deepEqual(badges(sum({ pinned: true, secret: true, one_time: true, target_device_id: DEV(3) }), NAMES), ["Pinned", "Secret", "One-time", "to Phone"]);
  assert.deepEqual(badges(sum({ one_time: true, taken: true, target_device_id: DEV(9), to_this_device: true }), NAMES), ["One-time, taken", "to this device"]);
  assert.equal(targetLabel(sum({ target_device_id: DEV(9) }), NAMES), "to another device");
  assert.equal(kindLabel(sum({ kind: null, size: null, state: "not_opened" })), "paste");
  assert.equal(sizeLabel(999), "999 B");
  assert.equal(sizeLabel(340_000), "340 KB");
  assert.equal(sizeLabel(2_100_000), "2.1 MB");
  assert.equal(relativeTime(null, 0), "");
  assert.equal(relativeTime(0, 3 * 86_400_000), "3 d ago");
  assert.equal(lifetimeLeft(0, 1), "expired");
  assert.equal(lifetimeLeft(1 + 30_000, 1), "expires in 1 min");
  assert.equal(lifetimeLeft(2 * 86_400_000 + 1, 1), "expires in 2 d");
});

test("row actions: copy text, reveal/take one-time, save files, open links only for http(s)", () => {
  assert.deepEqual(rowActions(sum()), { copy: true, reveal: false, take: false, save: false, openLink: false });
  assert.deepEqual(rowActions(sum({ secret: true })), { copy: true, reveal: true, take: false, save: false, openLink: false });
  assert.deepEqual(rowActions(sum({ one_time: true, state: "not_opened", kind: null })), { copy: true, reveal: true, take: true, save: false, openLink: false });
  assert.deepEqual(rowActions(sum({ kind: "file" })), { copy: false, reveal: false, take: false, save: true, openLink: false });
  assert.deepEqual(rowActions(sum({ kind: "image", secret: true })), { copy: false, reveal: true, take: false, save: true, openLink: false });
  assert.deepEqual(rowActions(sum({ kind: "file", secret: true })), { copy: false, reveal: false, take: false, save: true, openLink: false });
  assert.deepEqual(rowActions(sum({ state: "unreadable" })), { copy: false, reveal: false, take: false, save: false, openLink: false });
  const link = sum({ preview: "https://example.test/a?b=1", link: true });
  assert.equal(linkTarget(link), "https://example.test/a?b=1");
  assert.equal(rowActions(link).openLink, true);
  assert.equal(linkTarget(sum({ preview: "https://example.test/x", link: true, preview_truncated: true })), null);
  assert.equal(linkTarget(sum({ preview: "javascript:alert(1)", link: true })), null);
  for (const bad of ["javascript:alert(1)", "data:text/html,x", "https://", "http://a b", "https://user:pw@example.test/", "ftp://example.test/", "file:///etc/x"]) {
    assert.equal(isOpenableLink(bad), false, bad);
  }
  assert.equal(isOpenableLink("http://example.test"), true);
});

test("filter: text previews, titles, file names (case-insensitive)", () => {
  const e = [sum({ paste_id: ID(1), preview: "Alpha" }), sum({ paste_id: ID(2), title: "Beta", preview: "x" }), sum({ paste_id: ID(3), kind: "file", file_name: "gamma.txt", preview: null })];
  assert.deepEqual(
    filterEntries(e, "BETA").map((s) => s.pasteId),
    [ID(2)],
  );
  assert.deepEqual(
    filterEntries(e, "gamma").map((s) => s.pasteId),
    [ID(3)],
  );
  assert.equal(filterEntries(e, " ").length, 3);
});

test("long text collapses after 20 lines", () => {
  const t = Array.from({ length: 25 }, (_, i) => `line ${i}`).join("\n");
  const c = collapseLines(t);
  assert.equal(c.more, true);
  assert.equal(c.text.split("\n").length, 20);
  assert.deepEqual(collapseLines("a\nb"), { text: "a\nb", more: false });
});

test("devices: targets exclude this device and sort by name", () => {
  const d = parseDevices(
    JSON.stringify({
      device_id: DEV(1),
      devices: [
        { device_id: DEV(1), name: "This browser", platform: "web" },
        { device_id: DEV(3), name: "Phone", platform: "android" },
        { device_id: DEV(2), name: "Laptop", platform: "linux" },
      ],
    }),
  );
  assert.ok(d);
  assert.deepEqual(
    targetChoices(d.devices, d.me).map((x) => x.name),
    ["Laptop", "Phone"],
  );
  assert.equal(parseDevices(JSON.stringify({ device_id: DEV(1), devices: [{ device_id: DEV(2) }] })), null);
});

test("settings: malformed storage reads as everything off", () => {
  assert.deepEqual(parseSettings(null), DEFAULT_SETTINGS);
  assert.deepEqual(parseSettings({ notifications: "yes", autoCopy: 1, defaultLifetime: "2y" }), DEFAULT_SETTINGS);
  assert.deepEqual(parseSettings({ notifications: true, autoCopy: true, defaultLifetime: "1d" }), { notifications: true, autoCopy: true, defaultLifetime: "1d" });
});

// ---- arrivals: notifications (§5.2), auto-copy (§5.3), live vs catch-up (§15) -----------------------

test("list cause: live only for a nudge above the last completed list", () => {
  assert.equal(listCause("unlock", null, null), "unlock");
  assert.equal(listCause("nudge", 5, 4), "live");
  assert.equal(listCause("nudge", 4, 4), "catch_up");
  assert.equal(listCause("nudge", 1, null), "live");
  assert.equal(listCause("other", null, 1), "catch_up");
});

test("notifications: opt-in, never the first list, only from others to me, never content", () => {
  const mine = sum({ paste_id: ID(1), from_this_device: true });
  const toOther = sum({ paste_id: ID(2), target_device_id: DEV(3) });
  const toMe = sum({ paste_id: ID(3), target_device_id: DEV(9), to_this_device: true, created_at: 50 });
  const all = sum({ paste_id: ID(4), created_at: 40 });
  const a = arrivals([mine, toOther, toMe, all, sum({ paste_id: ID(5), state: "unreadable" })], new Set([ID(9)]));
  assert.deepEqual(
    a.map((s) => s.pasteId),
    [ID(1), ID(2), ID(3), ID(4)],
    "newest first (1 and 2 at 1000, by id)",
  );
  assert.deepEqual(toNotify(a, "live", false), []);
  assert.deepEqual(toNotify(a, "unlock", true), []);
  assert.deepEqual(
    toNotify(a, "catch_up", true).map((s) => s.pasteId),
    [ID(3), ID(4)],
  );
  assert.equal(forMe(mine), false);
  assert.equal(noticeText(sum({ size: 1200, title: "Hidden title", preview: "content" }), NAMES), "Paste from Laptop · text, 1.2 KB");
  assert.equal(noticeText(sum({ secret: true }), NAMES), "Secret paste from Laptop");
  assert.equal(noticeText(sum({ one_time: true, state: "not_opened", kind: null, size: null }), NAMES), "One-time paste from Laptop");
  assert.equal(noticeText(sum({ kind: "image", size: 340_000, file_name: "x.png" }), NAMES), "Paste from Laptop · image, 340 KB");
});

test("auto-copy: live only, newest text for me, one-time only when targeted here, never files", () => {
  const file = sum({ paste_id: ID(1), kind: "file", created_at: 90 });
  const text = sum({ paste_id: ID(2), created_at: 80 });
  const older = sum({ paste_id: ID(3), created_at: 70 });
  assert.equal(autoCopyPick([file, text, older], "live", true)?.pasteId, ID(2));
  assert.equal(autoCopyPick([file, text], "catch_up", true), null);
  assert.equal(autoCopyPick([file, text], "unlock", true), null);
  assert.equal(autoCopyPick([file, text], "live", false), null);
  const onceAll = sum({ paste_id: ID(4), one_time: true, state: "not_opened", kind: null });
  const onceMe = sum({ paste_id: ID(5), one_time: true, state: "not_opened", kind: null, target_device_id: DEV(9), to_this_device: true });
  assert.equal(autoCopyPick([onceAll], "live", true), null);
  assert.equal(autoCopyPick([onceAll, onceMe], "live", true)?.pasteId, ID(5));
  assert.equal(autoCopyPick([sum({ from_this_device: true })], "live", true), null);
});

test("paste-root errors: rollback and stale epoch need a reset; others are not root states", () => {
  assert.equal(rootStateForError("paste_root_rollback"), "rollback_detected");
  assert.equal(rootStateForError("paste_root_stale_epoch"), "needs_reset");
  assert.equal(rootStateForError("paste_root_signature_invalid"), "needs_reset");
  assert.equal(rootStateForError("transport"), null);
});

// ---- files (§10) ------------------------------------------------------------------------------------

test("save names: last path component, no leading dots or control/format characters", () => {
  assert.equal(safeFileName("../../etc/passwd", 0), "passwd");
  assert.equal(safeFileName("C:\\x\\..\\.hidden", 0), "hidden");
  assert.equal(safeFileName("a\u202Egnp.exe", 0), "agnp.exe");
  assert.equal(safeFileName("\u0000\u0001", Date.UTC(2026, 10, 25)), "paste-2026-11-25");
  assert.equal(safeFileName(null, Date.UTC(2026, 0, 2)), "paste-2026-01-02");
  assert.equal(safeFileName("x".repeat(300), 0).length, 200);
});

function png(w: number, h: number): Uint8Array {
  const b = new Uint8Array(33);
  b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
  new DataView(b.buffer).setUint32(16, w);
  new DataView(b.buffer).setUint32(20, h);
  return b;
}

function gif(screenW: number, screenH: number, frameW: number, frameH: number): Uint8Array {
  const b = new Uint8Array(30);
  b.set([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]);
  const v = new DataView(b.buffer);
  v.setUint16(6, screenW, true);
  v.setUint16(8, screenH, true);
  b[10] = 0; // no global colour table
  b[13] = 0x2c;
  v.setUint16(18, frameW, true);
  v.setUint16(20, frameH, true);
  return b;
}

test("images: sniffed by bytes (never SVG), header sizes, caps for frame and GIF screen", () => {
  assert.equal(sniffImage(png(1, 1)), "png");
  assert.equal(sniffImage(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), "jpeg");
  assert.equal(sniffImage(gif(1, 1, 1, 1)), "gif");
  assert.equal(sniffImage(new TextEncoder().encode("RIFF\0\0\0\0WEBPVP8 ")), "webp");
  assert.equal(sniffImage(new TextEncoder().encode("<svg xmlns='x'/>")), null);
  assert.deepEqual(imageSize(png(640, 480), "png"), { width: 640, height: 480 });
  assert.deepEqual(previewSize(png(640, 480), "png"), { width: 640, height: 480 });
  assert.equal(previewSize(png(9000, 10), "png"), null);
  assert.equal(previewSize(png(5000, 5000), "png"), null, "25 Mpx is above 16");
  assert.deepEqual(previewSize(gif(10, 10, 10, 10), "gif"), { width: 10, height: 10 });
  assert.equal(previewSize(gif(60_000, 60_000, 10, 10), "gif"), null, "a huge logical screen is refused");
  assert.equal(previewSize(new Uint8Array(4), "png"), null);
  assert.deepEqual(fitThumb(1024, 512), { width: 256, height: 128 });
  assert.deepEqual(fitThumb(10, 20), { width: 10, height: 20 });
  assert.equal(autoPreview(sum({ kind: "image", size: 8 * 1024 * 1024 })), true);
  assert.equal(autoPreview(sum({ kind: "image", size: 8 * 1024 * 1024 + 1 })), false);
  assert.equal(autoPreview(sum({ kind: "image", size: 10, secret: true })), false);
});

// ---- the transport's paste routes (api.md §18.1, P6) ---------------------------------------------

test("transport: the paste routes pass; item, vault and device writes still don't", () => {
  const p = ID(1);
  const ok: [string, string][] = [
    ["GET", "/v1/paste-root"],
    ["PUT", "/v1/paste-root"],
    ["GET", "/v1/paste-devices"],
    ["GET", "/v1/pastes"],
    ["POST", "/v1/pastes"],
    ["GET", `/v1/pastes/${p}`],
    ["PATCH", `/v1/pastes/${p}`],
    ["DELETE", `/v1/pastes/${p}`],
    ["PUT", `/v1/pastes/${p}/parts/0`],
    ["PUT", `/v1/pastes/${p}/parts/12`],
    ["POST", `/v1/pastes/${p}/complete`],
    ["POST", `/v1/pastes/${p}/take`],
    ["GET", `/v1/pastes/${p}/blob`],
  ];
  for (const [m, path] of ok) {
    assert.ok(allowedPasteCall(m, path), `${m} ${path}`);
    assert.ok(allowedCall(m, path, false), `${m} ${path} via allowedCall`);
  }
  const no: [string, string][] = [
    ["DELETE", "/v1/pastes"],
    ["DELETE", "/v1/paste-root"],
    ["PUT", `/v1/pastes/${p}`],
    ["POST", `/v1/pastes/${p}`],
    ["PUT", `/v1/pastes/${p}/parts/01`],
    ["PUT", `/v1/pastes/${p}/parts/-1`],
    ["GET", `/v1/pastes/${p}/blob?x=1`],
    ["GET", "/v1/pastes/short"],
    ["POST", `/v1/pastes/${p}/delete`],
    ["POST", `/v1/vaults/${p}/commit`],
    ["PATCH", `/v1/devices/${p}`],
    ["GET", "/v1/devices"],
    ["POST", "/v1/account/rotate-keys"],
  ];
  for (const [m, path] of no) {
    assert.ok(!allowedPasteCall(m, path), `${m} ${path}`);
    assert.ok(!allowedCall(m, path, false), `${m} ${path} via allowedCall`);
  }
  assert.ok(!allowedCall("GET", `/v1/pastes/${p}/../../vaults`, false));
});

// ---- the socket (§3, §14; api §18.5) --------------------------------------------------------------

interface FakeSock extends SocketLike {
  open(): void;
  msg(data: unknown): void;
  closeFromServer(code: number): void;
  closedWith: number | null;
}

function harness(refresh?: () => Promise<void>) {
  let t = 0;
  const timers = new Map<number, { at: number; fn: () => void }>();
  let nextId = 1;
  const socks: FakeSock[] = [];
  const events: WsEvent[] = [];
  let polls = 0;
  let gone = 0;
  let refreshes = 0;
  const sock = (): FakeSock => {
    const h: { open?: () => void; msg?: (d: unknown) => void; close?: (c: number) => void } = {};
    const s: FakeSock = {
      closedWith: null,
      close(code) {
        s.closedWith = code ?? 1000;
      },
      onOpen: (fn) => (h.open = fn),
      onMessage: (fn) => (h.msg = fn),
      onClose: (fn) => (h.close = fn),
      open: () => h.open?.(),
      msg: (d) => h.msg?.(d),
      closeFromServer: (c) => h.close?.(c),
    };
    socks.push(s);
    return s;
  };
  const ps = new PasteSocket({
    open: sock,
    parse: parseWsEvent,
    onEvent: (e) => events.push(e),
    onSessionGone: () => gone++,
    refresh: async () => {
      refreshes++;
      if (refresh) await refresh();
    },
    onPoll: () => polls++,
    setTimer: (fn, ms) => {
      const id = nextId++;
      timers.set(id, { at: t + ms, fn });
      return id;
    },
    clearTimer: (id) => timers.delete(id as number),
    now: () => t,
    random: () => 0.5,
  });
  const flush = async (): Promise<void> => {
    for (let i = 0; i < 10; i++) await Promise.resolve();
  };
  const advance = async (ms: number): Promise<void> => {
    await flush();
    const end = t + ms;
    for (;;) {
      let next: [number, { at: number; fn: () => void }] | null = null;
      for (const e of timers) if (e[1].at <= end && (next === null || e[1].at < next[1].at)) next = e;
      if (next === null) break;
      timers.delete(next[0]);
      t = next[1].at;
      next[1].fn();
      await flush();
    }
    t = end;
  };
  return { ps, socks, events, advance, polls: () => polls, gone: () => gone, refreshes: () => refreshes };
}

const READY = JSON.stringify({ t: "ready", seq: 3, token_expires_at: 999_999 });

test("socket: ready then nudges; nothing before ready; alive and unknown frames are not events", () => {
  const h = harness();
  h.ps.start();
  assert.equal(h.socks.length, 1);
  const s = h.socks[0]!;
  s.open();
  s.msg(JSON.stringify({ t: "paste", seq: 9 }));
  assert.equal(h.events.length, 0, "nothing counts before ready");
  s.msg(READY);
  assert.equal(h.ps.live, true);
  s.msg(JSON.stringify({ t: "alive" }));
  s.msg(JSON.stringify({ t: "something-new" }));
  s.msg(new Uint8Array(3));
  s.msg(JSON.stringify({ t: "paste", seq: 4 }));
  s.msg(JSON.stringify({ t: "vault" }));
  assert.deepEqual(
    h.events.map((e) => e.t),
    ["ready", "paste", "vault"],
  );
});

test("socket: a token refresh reconnects (after the 1 s minimum) with a new socket", async () => {
  const h = harness();
  h.ps.start();
  h.socks[0]!.open();
  h.socks[0]!.msg(READY);
  h.ps.restart();
  assert.equal(h.socks[0]!.closedWith, 1000);
  assert.equal(h.ps.live, false);
  await h.advance(999);
  assert.equal(h.socks.length, 1);
  await h.advance(1);
  assert.equal(h.socks.length, 2);
  // Events of the old socket are ignored.
  h.socks[0]!.msg(JSON.stringify({ t: "vault" }));
  assert.equal(h.events.filter((e) => e.t === "vault").length, 0);
});

test("socket: 4403 ends the session and stops; 4401 refreshes and reconnects; 1013 backs off", async () => {
  const a = harness();
  a.ps.start();
  a.socks[0]!.open();
  a.socks[0]!.closeFromServer(CLOSE_NOT_ALLOWED);
  assert.equal(a.gone(), 1);
  await a.advance(120_000);
  assert.equal(a.socks.length, 1, "no reconnect after 4403");
  assert.equal(a.polls(), 0, "no polling after 4403");

  const b = harness();
  b.ps.start();
  b.socks[0]!.open();
  b.socks[0]!.closeFromServer(CLOSE_TOKEN_EXPIRED);
  await b.advance(0);
  assert.equal(b.refreshes(), 1);
  await b.advance(1_200);
  assert.equal(b.socks.length, 2);

  const c = harness();
  c.ps.start();
  c.socks[0]!.open();
  c.socks[0]!.closeFromServer(CLOSE_TRY_LATER);
  await c.advance(1_000);
  assert.equal(c.socks.length, 2);
  c.socks[1]!.closeFromServer(CLOSE_TRY_LATER);
  await c.advance(1_999);
  assert.equal(c.socks.length, 2, "the second wait is 2 s");
  await c.advance(1);
  assert.equal(c.socks.length, 3);
});

test("socket: no frame for 90 s drops it (4000) and reconnects; the back-off resets after 60 s alive", async () => {
  const h = harness();
  h.ps.start();
  h.socks[0]!.open();
  h.socks[0]!.msg(READY);
  await h.advance(READ_DEADLINE_MS - 1);
  assert.equal(h.socks[0]!.closedWith, null);
  await h.advance(1);
  assert.equal(h.socks[0]!.closedWith, CLOSE_STALE);
  // It lived ≥ 60 s: the next wait is the first back-off step (1 s).
  await h.advance(1_000);
  assert.equal(h.socks.length, 2);
  assert.ok(ALIVE_RESET_MS < READ_DEADLINE_MS);
  // `alive` frames keep a quiet socket.
  h.socks[1]!.open();
  for (let i = 0; i < 5; i++) {
    await h.advance(30_000);
    h.socks[1]!.msg(JSON.stringify({ t: "alive" }));
  }
  assert.equal(h.socks[1]!.closedWith, null);
});

test("socket: the 15 s poll runs only while no socket is live; stop ends everything", async () => {
  const h = harness();
  h.ps.start();
  await h.advance(POLL_MS);
  assert.equal(h.polls(), 1, "not connected yet: poll");
  h.socks[0]!.open();
  h.socks[0]!.msg(READY);
  await h.advance(POLL_MS * 2);
  assert.equal(h.polls(), 1, "live: no poll");
  h.socks[0]!.closeFromServer(1006);
  await h.advance(POLL_MS);
  assert.ok(h.polls() >= 2, "dropped: polling again");
  h.ps.stop();
  const n = h.socks.length;
  const p = h.polls();
  await h.advance(300_000);
  assert.equal(h.socks.length, n);
  assert.equal(h.polls(), p);
});

test("socket: back-off 1 s → 30 s with ±20 % jitter, never under 1 s", () => {
  assert.equal(backoffMs(0, 0.5), 1_000);
  assert.equal(backoffMs(0, 0), 1_000);
  assert.equal(backoffMs(1, 0.5), 2_000);
  assert.equal(backoffMs(10, 0.5), 30_000);
  assert.equal(backoffMs(10, 0.999_999), 36_000);
  assert.equal(backoffMs(10, 0), 24_000);
});

test("socket frames: parseWsMessage JSON shapes; anything else is ignored", () => {
  assert.deepEqual(parseWsEvent(READY), { t: "ready", seq: 3, token_expires_at: 999_999 });
  assert.deepEqual(parseWsEvent('{"t":"paste","seq":2}'), { t: "paste", seq: 2 });
  assert.deepEqual(parseWsEvent('{"t":"paste","seq":-1}'), { t: "ignored" });
  assert.deepEqual(parseWsEvent("nope"), { t: "ignored" });
  assert.deepEqual(parseWsEvent('{"t":"ignored"}'), { t: "ignored" });
});

test("socket: a restart while a 4401 refresh is pending leaves exactly one socket (review M3)", async () => {
  let release: () => void = () => undefined;
  // A refresh that waits until released.
  const h = harness(() => new Promise<void>((r) => (release = r)));
  h.ps.start();
  h.socks[0]!.open();
  h.socks[0]!.closeFromServer(CLOSE_TOKEN_EXPIRED);
  h.ps.restart();
  await h.advance(1_000);
  assert.equal(h.socks.length, 2, "the restart connected");
  release();
  await h.advance(60_000);
  assert.equal(h.socks.length, 2, "the refresh's retry didn't open a second one");
  assert.equal(h.socks[1]!.closedWith, null);
});

test("socket: a handshake that never opens is dropped after 90 s and retried (review L4)", async () => {
  const h = harness();
  h.ps.start();
  await h.advance(READ_DEADLINE_MS);
  assert.equal(h.socks[0]!.closedWith, CLOSE_STALE);
  await h.advance(1_000);
  assert.equal(h.socks.length, 2);
});
