// D72 Paste, the pure rules (src/shared/paste.ts): composer (paste.md §2, §4), list shaping and
// masking (§5.1, §6), notifications and auto-copy (§5.2, §5.3), settings (§9), files and images (§10).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  DEFAULT_SETTINGS,
  MASK,
  clampLifetime,
  lifetimesFor,
  type IsLive,
  arrivals,
  autoCopyPick,
  badges,
  collapseLines,
  composerProblem,
  draftJson,
  filterEntries,
  fitThumb,
  imageSize,
  isOpenableLink,
  kindLabel,
  lifetimeLeft,
  linkTarget,
  newComposer,
  noticeCanCopy,
  noticeText,
  parseListView,
  parseDevices,
  parseSettings,
  parseSummary,
  previewAllowed,
  previewSize,
  autoPreview,
  relativeTime,
  rowActions,
  rowHeading,
  rowPreview,
  safeFileName,
  senderLabel,
  setLifetime,
  setSecret,
  sizeLabel,
  sniffImage,
  targetChoices,
  deviceNames,
  liveArrivals,
  toNotify,
} from "../../src/shared/paste.js";
import { fakeIsLive, paste, summaryJson } from "./paste-fakes.js";

const S = (p: Parameters<typeof paste>[1] = {}, n = 1) => parseSummary(summaryJson(paste(n, p)))!;

describe("paste lifetime cap (D90 (2), paste.md §2)", () => {
  it("offers never only without a cap, and no finite choice above it", () => {
    assert.deepEqual(lifetimesFor(null), ["10m", "1h", "1d", "7d", "30d", "never"]);
    assert.deepEqual(lifetimesFor(undefined), ["10m", "1h", "1d", "7d", "30d", "never"]);
    assert.deepEqual(lifetimesFor(366 * 86_400), ["10m", "1h", "1d", "7d", "30d"]);
    assert.deepEqual(lifetimesFor(86_400), ["10m", "1h", "1d"]);
    assert.deepEqual(lifetimesFor(10 * 86_400), ["10m", "1h", "1d", "7d"]);
  });
  it("a saved default the cap doesn't offer becomes the longest offered choice", () => {
    assert.equal(clampLifetime("never", 366 * 86_400), "30d");
    assert.equal(clampLifetime("30d", 86_400), "1d");
    assert.equal(clampLifetime("7d", 366 * 86_400), "7d");
    assert.equal(clampLifetime("never", null), "never");
  });
});

describe("paste composer (§2, §4)", () => {
  it("starts from the device defaults: 7 days, all devices, Secret and one-time off", () => {
    const c = newComposer(DEFAULT_SETTINGS);
    assert.deepEqual(c, { secret: false, once: false, pinned: false, lifetime: "7d", lifetimeChosen: false, title: "", target: null });
    assert.equal(newComposer({ ...DEFAULT_SETTINGS, defaultLifetime: "1d" }).lifetime, "1d");
  });

  it("Secret on switches one-time on and the lifetime to 10 min; the user may change both; off changes nothing else", () => {
    let c = setSecret(newComposer(DEFAULT_SETTINGS), true);
    assert.equal(c.secret, true);
    assert.equal(c.once, true);
    assert.equal(c.lifetime, "10m");
    c = { ...c, once: false };
    c = setLifetime(c, "1h");
    assert.deepEqual([c.once, c.lifetime, c.lifetimeChosen], [false, "1h", true]);
    c = setSecret(c, false);
    assert.deepEqual([c.secret, c.once, c.lifetime], [false, false, "1h"]);
  });

  it("refuses an empty text, an oversized text and a file above the server's limit, before anything is sealed", () => {
    assert.equal(composerProblem("   ", null, 100), "paste_empty");
    assert.equal(composerProblem("x".repeat(1_000_001), null, 100), "paste_too_long");
    assert.equal(composerProblem("hello", null, 100), null);
    assert.equal(composerProblem("", { size: 101 }, 100), "paste_file_too_large");
    assert.equal(composerProblem("", { size: 100 }, 100), null);
  });

  it("builds the WASM draft: auto-Secret for text only, lifetime in ms or null, title trimmed and capped", () => {
    const c = { ...setSecret(newComposer(DEFAULT_SETTINGS), true), pinned: true, title: `  ${"t".repeat(300)} ` };
    const d = JSON.parse(draftJson(c, { file: null, source: "typed", pageUrl: null, maxFileBytes: 5 })) as Record<string, unknown>;
    assert.equal(d["auto_secret"], true);
    assert.equal(d["lifetime_ms"], 600_000);
    assert.equal(d["lifetime_chosen"], true);
    assert.equal(d["target"], null, "all my devices");
    const t = JSON.parse(draftJson({ ...c, target: "bGFwdG9wbGFwdG9wbGFwdG8" }, { file: null, source: "typed", pageUrl: null, maxFileBytes: null })) as Record<string, unknown>;
    assert.equal(t["target"], "bGFwdG9wbGFwdG9wbGFwdG8");
    assert.equal((d["title"] as string).length, 256);
    assert.equal(d["max_file_bytes"], 5);
    const f = JSON.parse(draftJson(setLifetime(newComposer(DEFAULT_SETTINGS), "never"), { file: { name: "a.png", mime: "image/png" }, source: "typed", pageUrl: null, maxFileBytes: null })) as Record<string, unknown>;
    assert.equal(f["auto_secret"], false, "files are never matched against the vault");
    assert.equal(f["lifetime_ms"], null);
    assert.deepEqual(f["file"], { name: "a.png", mime: "image/png" });
    assert.equal(f["title"], null);
  });
});

describe("paste list shaping and masking (§5.1, §6)", () => {
  it("masks Secret pastes whatever the source sent: no preview, page URL, link, title or file name", () => {
    const raw = { ...summaryJson(paste(1, { secret: true })), preview: "leak", page_url: "https://x.test", link: true, preview_truncated: true, title: "Bank", file_name: "pin.txt" };
    const s = parseSummary(raw)!;
    assert.equal(s.title, null);
    assert.equal(s.fileName, null);
    assert.equal(rowHeading(s), "Secret paste");
    assert.deepEqual(filterEntries([s], "bank"), [], "the filter doesn't see a Secret's title");
    assert.equal(rowHeading(parseSummary({ ...summaryJson(paste(2, { secret: true, kind: "file", bytes: new Uint8Array(1) })), file_name: "x.pdf" })!), "Secret file");
    assert.equal(s.preview, null);
    assert.equal(s.pageUrl, null);
    assert.equal(s.link, false);
    assert.equal(s.previewTruncated, false);
    assert.equal(rowPreview(s), MASK);
    assert.equal(linkTarget(s), null);
    assert.ok(badges(s).includes("Secret"));
  });

  it("refuses malformed summaries and lists", () => {
    assert.equal(parseSummary({ ...summaryJson(paste(1)), extra: 1 }), null);
    assert.equal(parseSummary({ ...summaryJson(paste(1)), paste_id: "bad id" }), null);
    assert.equal(parseSummary({ ...summaryJson(paste(1)), state: "weird" }), null);
    assert.equal(parseSummary({ ...summaryJson(paste(1)), size: -1 }), null);
    assert.equal(parseListView({ entries: [{}] }, "standalone"), null);
    assert.equal(parseListView({}, "standalone"), null);
    // D90: the lifetime cap (seconds, ≥ 1 day) is read; anything else is no cap.
    assert.equal(parseListView({ max_lifetime_s: 86_400, entries: [] }, "paired")!.maxLifetimeS, 86_400);
    assert.equal(parseListView({ max_lifetime_s: 5, entries: [] }, "paired")!.maxLifetimeS, null);
    assert.equal(parseListView({ entries: [] }, "paired")!.maxLifetimeS, null);
    const v = parseListView({ state: "needs_reset", live: true, max_file_bytes: 9, entries: [summaryJson(paste(1))] }, "paired")!;
    assert.deepEqual([v.mode, v.state, v.live, v.maxFileBytes, v.entries.length], ["paired", "needs_reset", true, 9, 1]);
  });

  it("names the sender (this device / the desktop app's name / another device) and the target", () => {
    assert.equal(senderLabel(S({ fromThisDevice: true })), "this device");
    assert.equal(senderLabel(S()), "another device");
    assert.equal(senderLabel(parseSummary({ ...summaryJson(paste(1)), sender_name: "Laptop" })!), "Laptop");
    assert.ok(badges(S({ target: "me" })).includes("to this device"));
    assert.ok(badges(S({ target: "other" })).includes("to another device"));
    assert.deepEqual(badges(S()), []);
    assert.deepEqual(badges(S({ pinned: true, oneTime: true, taken: true })), ["Pinned", "One-time, taken"]);
  });

  it("names senders and targets from paste-devices (api §18.5a), falling back to 'another device'", () => {
    const d = parseDevices({
      device_id: "bWVtZW1lbWVtZW1lbWVtZQ",
      devices: [
        { device_id: "bWVtZW1lbWVtZW1lbWVtZQ", name: "Edge", platform: "extension" },
        { device_id: "b3RoZXJvdGhlcm90aGVyMQ", name: "Laptop", platform: "linux" },
        { device_id: "cGhvbmVwaG9uZXBob25lMQ", name: "Bphone", platform: "android" },
      ],
    })!;
    const names = deviceNames(d.devices);
    const s = S({ target: "other" });
    assert.equal(senderLabel(s, names), "Laptop");
    assert.ok(badges(s, names).includes("to Laptop"));
    assert.equal(senderLabel(S({ fromThisDevice: true }), names), "this device");
    assert.equal(senderLabel(parseSummary({ ...summaryJson(paste(1)), sender_device_id: "dW5rbm93bnVua25vd251bms" })!, names), "another device");
    assert.equal(noticeText(S(), names), "Paste from Laptop · text, 6 B");
    assert.deepEqual(targetChoices(d.devices, d.me).map((x) => x.name), ["Bphone", "Laptop"], "not this browser; by name");
    assert.equal(parseDevices({ device_id: "x y", devices: [] }), null);
    assert.equal(parseDevices({ device_id: "bWVtZW1lbWVtZW1lbWVtZQ", devices: [{ device_id: "a", name: 5, platform: "x" }] }), null);
  });

  it("lists a waiting one-time paste as 'One-time paste from X' with Take, Reveal and Copy (which takes it)", () => {
    const s = S({ oneTime: true, opened: false });
    assert.equal(rowHeading(s), "One-time paste from another device");
    assert.equal(rowPreview(s), null, "nothing of it is shown before a take");
    const a = rowActions(s, "standalone");
    assert.deepEqual([a.take, a.copy, a.reveal, a.save], [true, true, true, false]);
  });

  it("offers per kind and mode: files are saved standalone and go to the desktop app paired; previews only for images", () => {
    const img = S({ kind: "image", bytes: new Uint8Array(10) });
    assert.equal(rowActions(img, "standalone").save, true);
    assert.equal(rowActions(img, "standalone").preview, true);
    assert.equal(rowActions(img, "standalone").copy, false, "the extension copies text only");
    assert.equal(rowActions(img, "paired").save, false);
    assert.equal(rowActions(img, "paired").openInDesktop, true);
    assert.equal(rowActions(S({ kind: "image", secret: true, bytes: new Uint8Array(1) }), "standalone").preview, false, "a Secret image only after reveal");
    assert.equal(rowActions(S({ kind: "image", secret: true, bytes: new Uint8Array(1) }), "standalone").reveal, true);
    assert.equal(rowHeading(S({ kind: "image", secret: true })), "Secret image");
    const unreadable = parseSummary({ ...summaryJson(paste(1)), state: "unreadable", unreadable: "paste_root_epoch_mismatch" })!;
    assert.deepEqual(Object.values(rowActions(unreadable, "standalone")).filter(Boolean), []);
    assert.equal(rowHeading(unreadable), "Unreadable paste");
  });

  it("opens only one whole http(s) URL, on a click", () => {
    const link = parseSummary({ ...summaryJson(paste(1, { text: "https://example.test/a" })), link: true })!;
    assert.equal(linkTarget(link), "https://example.test/a");
    assert.equal(rowActions(link, "standalone").openLink, true);
    assert.equal(linkTarget(parseSummary({ ...summaryJson(paste(1, { text: "javascript:alert(1)" })), link: true })!), null);
    for (const bad of ["ftp://x.test", "https://a b", "http:/x", "https://", "see https://x.test"]) assert.equal(isOpenableLink(bad), false, bad);
    const page = parseSummary({ ...summaryJson(paste(1, { text: "" })), page_url: "https://example.test/page", link: true })!;
    assert.equal(linkTarget(page), "https://example.test/page");
  });

  it("filters the decrypted list by text, title and file name, never by a Secret's content", () => {
    const list = [S({ text: "hello world" }, 1), parseSummary({ ...summaryJson(paste(2, { text: "x" })), title: "Wi-Fi" })!, S({ secret: true, text: "hello secret" }, 3), S({ kind: "file", bytes: new Uint8Array(1) }, 4)];
    assert.deepEqual(filterEntries(list, "HELLO").map((s) => s.pasteId), [list[0]!.pasteId]);
    assert.deepEqual(filterEntries(list, "wi-fi").map((s) => s.pasteId), [list[1]!.pasteId]);
    assert.deepEqual(filterEntries(list, "shot").map((s) => s.pasteId), [list[3]!.pasteId]);
    assert.equal(filterEntries(list, " ").length, 4);
  });

  it("auto-previews only non-Secret images up to 8 MiB; larger ones on a click", () => {
    assert.equal(autoPreview(S({ kind: "image", bytes: new Uint8Array(8 * 1024 * 1024) })), true);
    assert.equal(autoPreview(S({ kind: "image", bytes: new Uint8Array(8 * 1024 * 1024 + 1) })), false);
    assert.equal(autoPreview(S({ kind: "image", secret: true, bytes: new Uint8Array(10) })), false);
    assert.equal(autoPreview(S({ kind: "file", bytes: new Uint8Array(10) })), false);
  });

  it("collapses long text after 20 lines, and writes sizes, times and lifetimes", () => {
    const t = Array.from({ length: 25 }, (_, i) => `l${i}`).join("\n");
    assert.deepEqual(collapseLines(t), { text: Array.from({ length: 20 }, (_, i) => `l${i}`).join("\n"), more: true });
    assert.deepEqual(collapseLines("a\nb"), { text: "a\nb", more: false });
    assert.deepEqual([sizeLabel(999), sizeLabel(1_200), sizeLabel(340_000), sizeLabel(2_100_000)], ["999 B", "1.2 KB", "340 KB", "2.1 MB"]);
    assert.equal(kindLabel(S({ text: "x".repeat(1_200) })), "text, 1.2 KB");
    assert.equal(kindLabel(S({ oneTime: true, opened: false })), "one-time paste");
    const now = 10 * 86_400_000;
    assert.equal(relativeTime(now - 5_000, now), "just now");
    assert.equal(relativeTime(now - 5 * 60_000, now), "5 min ago");
    assert.equal(lifetimeLeft(null, now), "never expires");
    assert.equal(lifetimeLeft(now + 9 * 60_000, now), "expires in 9 min");
    assert.equal(lifetimeLeft(now + 3 * 3_600_000, now), "expires in 3 h");
    assert.equal(lifetimeLeft(now - 1, now), "expired");
  });
});

describe("paste notifications and auto-copy (§5.2, §5.3)", () => {
  const known = new Set([paste(1).id]);

  it("arrivals are the new readable entries, newest first", () => {
    const list = [S({}, 1), S({}, 2), S({}, 3), parseSummary({ ...summaryJson(paste(4)), state: "unreadable" })!];
    assert.deepEqual(arrivals(list, known).map((s) => s.pasteId), [paste(3).id, paste(2).id]);
  });

  it("live arrivals are what the core's rule passes: it gets the nudge, whether the paste was seen, and the sender's time", () => {
    const calls: Array<Parameters<IsLive>> = [];
    const list = [S({ clientCreatedAt: 5_000 }, 1), S({ clientCreatedAt: 6_000 }, 2), S({ clientCreatedAt: null }, 3), parseSummary({ ...summaryJson(paste(4)), state: "unreadable" })!];
    const live = liveArrivals(list, known, true, 4_000, 7_000, fakeIsLive(calls));
    assert.deepEqual(live.map((s) => s.pasteId), [paste(2).id]);
    assert.deepEqual(calls, [
      [true, false, Number.NaN, 4_000, 7_000],
      [true, false, 6_000, 4_000, 7_000],
      [true, true, 5_000, 4_000, 7_000],
    ]);
    assert.deepEqual(liveArrivals(list, known, false, 4_000, 7_000, fakeIsLive()), [], "not through a nudge");
    assert.deepEqual(liveArrivals(list, known, true, 4_000, 7_000, () => false), [], "the rule's answer is final");
    assert.equal(parseSummary({ ...summaryJson(paste(1)), client_created_at: "soon" }), null);
  });

  it("notify only when on, never after an unlock, only for pastes from another device to all or to this device", () => {
    const a = [S({}, 2), S({ fromThisDevice: true }, 3), S({ target: "other" }, 4), S({ target: "me" }, 5)];
    assert.deepEqual(toNotify(a, "live", false), []);
    assert.deepEqual(toNotify(a, "unlock", true), []);
    assert.deepEqual(toNotify(a, "catch_up", true), [], "a reconnect, a poll or an own change only lists (D105 (b))");
    assert.deepEqual(toNotify(a, "live", true).map((s) => s.pasteId), [paste(2).id, paste(5).id]);
  });

  it("notification text: sender and kind only, never content, title, name or URL", () => {
    const t = parseSummary({ ...summaryJson(paste(1, { text: "the content" })), title: "Title!", page_url: "https://x.test" })!;
    assert.equal(noticeText(t), "Paste from another device · text, 11 B");
    assert.equal(noticeText(S({ secret: true })), "Secret paste from another device");
    assert.equal(noticeText(S({ oneTime: true, opened: false })), "One-time paste from another device");
    assert.equal(noticeText(S({ kind: "image", bytes: new Uint8Array(340_000) })), "Paste from another device · image, 340 KB");
    for (const s of [t, S({ secret: true, text: "pw" })]) assert.ok(!/content|Title|x\.test|pw/.test(noticeText(s)));
    assert.equal(noticeCanCopy(S()), true);
    assert.equal(noticeCanCopy(S({ oneTime: true, opened: false })), true, "Copy takes a one-time paste");
    assert.equal(noticeCanCopy(S({ kind: "file", bytes: new Uint8Array(1) })), false);
  });

  it("auto-copy: live only, the newest text for this device, a one-time paste only when targeted here, never a file", () => {
    const text = S({}, 2);
    assert.equal(autoCopyPick([text], "catch_up", true), null, "never on catch-up");
    assert.equal(autoCopyPick([text], "unlock", true), null);
    assert.equal(autoCopyPick([text], "live", false), null, "off by default");
    assert.equal(autoCopyPick([S({}, 3), text], "live", true)?.pasteId, paste(3).id, "only the newest");
    assert.equal(autoCopyPick([S({ fromThisDevice: true }, 3)], "live", true), null);
    assert.equal(autoCopyPick([S({ target: "other" }, 3)], "live", true), null);
    assert.equal(autoCopyPick([S({ kind: "file", bytes: new Uint8Array(1) }, 3)], "live", true), null);
    assert.equal(autoCopyPick([S({ oneTime: true, opened: false }, 3)], "live", true), null, "untargeted one-time stays");
    assert.equal(autoCopyPick([S({ oneTime: true, opened: false, target: "me" }, 3)], "live", true)?.pasteId, paste(3).id);
  });
});

describe("paste settings (§9) and files (§10)", () => {
  it("settings are off by default; anything malformed reads as the defaults", () => {
    assert.deepEqual(parseSettings(undefined), DEFAULT_SETTINGS);
    assert.deepEqual(parseSettings({ notifications: "yes", autoCopy: 1, defaultLifetime: "2y" }), DEFAULT_SETTINGS);
    assert.deepEqual(parseSettings({ notifications: true, autoCopy: true, defaultLifetime: "never" }), { notifications: true, autoCopy: true, defaultLifetime: "never" });
  });

  it("save names: last component, no leading dots or control/format characters, empty → paste-<date>", () => {
    const now = Date.UTC(2026, 10, 22);
    assert.equal(safeFileName("../../etc/passwd", now), "passwd");
    assert.equal(safeFileName("C:\\x\\.bashrc", now), "bashrc");
    assert.equal(safeFileName("invoice\u202Efdp.exe", now), "invoicefdp.exe");
    assert.equal(safeFileName("a\u0000b.txt", now), "ab.txt");
    assert.equal(safeFileName("...", now), "paste-2026-11-22");
    assert.equal(safeFileName(null, now), "paste-2026-11-22");
  });

  const png = (w: number, h: number): Uint8Array => {
    const b = new Uint8Array(33);
    b.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13, 0x49, 0x48, 0x44, 0x52]);
    new DataView(b.buffer).setUint32(16, w);
    new DataView(b.buffer).setUint32(20, h);
    return b;
  };

  it("sniffs by the bytes only: PNG, JPEG, GIF, WebP; SVG and others are files", () => {
    assert.equal(sniffImage(png(1, 1)), "png");
    assert.equal(sniffImage(new Uint8Array([0xff, 0xd8, 0xff, 0xe0])), "jpeg");
    assert.equal(sniffImage(new TextEncoder().encode("GIF89a......")), "gif");
    assert.equal(sniffImage(new TextEncoder().encode("RIFF\0\0\0\0WEBPVP8 ")), "webp");
    assert.equal(sniffImage(new TextEncoder().encode('<svg xmlns="http://www.w3.org/2000/svg"/>')), null);
    assert.equal(sniffImage(new Uint8Array(0)), null);
  });

  it("reads the size from the header and keeps previews within the caps (8192 a side, 16 Mpx)", () => {
    assert.deepEqual(imageSize(png(640, 480), "png"), { width: 640, height: 480 });
    assert.equal(previewAllowed(imageSize(png(8192, 1953), "png")), true);
    assert.equal(previewAllowed(imageSize(png(8193, 10), "png")), false);
    assert.equal(previewAllowed(imageSize(png(5000, 5000), "png")), false, "25 Mpx");
    assert.equal(previewAllowed(imageSize(png(0, 5), "png")), false);
    assert.equal(previewAllowed(null), false);
    // GIF: the first frame's own size, not the logical screen.
    const gif = new Uint8Array([...new TextEncoder().encode("GIF89a"), 0x10, 0x27, 0x10, 0x27, 0x00, 0, 0, 0x2c, 0, 0, 0, 0, 3, 0, 2, 0, 0]);
    assert.deepEqual(imageSize(gif, "gif"), { width: 3, height: 2 });
    // JPEG: SOF0.
    const jpg = new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 4, 0, 0, 0xff, 0xc0, 0, 11, 8, 0, 20, 0, 30, 3, 0, 0, 0]);
    assert.deepEqual(imageSize(jpg, "jpeg"), { width: 30, height: 20 });
    // WebP VP8X.
    const vp8x = new Uint8Array(30);
    vp8x.set(new TextEncoder().encode("RIFF\0\0\0\0WEBPVP8X"));
    vp8x.set([99, 0, 0, 49, 0, 0], 24);
    assert.deepEqual(imageSize(vp8x, "webp"), { width: 100, height: 50 });
    assert.equal(imageSize(new Uint8Array(10), "png"), null);
    // GIF: the first frame AND the logical screen within the caps (review fix).
    const bigScreen = new Uint8Array([...new TextEncoder().encode("GIF89a"), 0xff, 0xff, 0xff, 0xff, 0x00, 0, 0, 0x2c, 0, 0, 0, 0, 3, 0, 2, 0, 0]);
    assert.deepEqual(imageSize(bigScreen, "gif"), { width: 3, height: 2 });
    assert.equal(previewSize(bigScreen, "gif"), null);
    assert.equal(previewSize(gif, "gif"), null, "a 10000×10000 screen: over 16 Mpx");
    assert.deepEqual(previewSize(png(640, 480), "png"), { width: 640, height: 480 });
    assert.deepEqual(fitThumb(1000, 500), { width: 256, height: 128 });
    assert.deepEqual(fitThumb(10, 5), { width: 10, height: 5 });
  });
});
