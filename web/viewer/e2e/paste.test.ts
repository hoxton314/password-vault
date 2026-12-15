// Paste (D72, docs/spec/paste.md §8.7) in the web viewer, end to end: two browsers enrolled as two
// `web` devices of the harness's synthetic account (each with its own synthetic YubiKey), the real
// pvault-server behind them, and the paste socket bridged to it (support.ts). Covers: sending text
// and a file, receiving through the socket, Secret masking (content, title) and reveal, one-time
// take, the vault match on send, copy, pin, lifetime, delete, "Save as" downloads, the socket's
// reconnect after a token refresh, and the 15 s polling fallback when the socket is refused.
// Synthetic data only.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
import { after, before, test } from "node:test";
import type { Page } from "playwright-core";
import { BINARY, DIST, enrol, login, open } from "./flows.js";
import { type Harness, startHarness } from "./harness.js";
import { allowedRequest, CSP, ORIGIN, openSession, type Session, type SocketRecord, until } from "./support.js";

let h: Harness;
let a: Session;
let b: Session;

before(async () => {
  h = await startHarness(BINARY, DIST);
  a = await openSession(h.state.api_base);
  b = await openSession(h.state.api_base);
  const [c0, c1] = h.state.credentials;
  assert.ok(c0 && c1, "the harness has two synthetic YubiKeys");
  await a.addAuthenticator([c0]);
  await b.addAuthenticator([c1]);
  for (const s of [a, b]) {
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
  }
});

after(async () => {
  await a?.close();
  await b?.close();
  await h?.stop();
});

/** Switches to the Paste page and waits for its first list and a live socket (`ready` relayed). */
async function pastePage(s: Session, opts: { socket?: boolean } = {}): Promise<void> {
  await s.page.getByTestId("tab-paste").click();
  await s.page.getByTestId("paste-page").waitFor();
  await until(async () => /^\d+ (of \d+ )?pastes?$/.test((await s.page.locator(".paste .list-head").textContent()) ?? ""), "the first paste list", 60_000);
  if (opts.socket !== false) {
    // The socket opens at sign-in (paste.md §3: while the page is open), not on the tab switch.
    await until(() => liveSocket(s) !== null, "the paste socket's ready", 30_000);
  }
}

/** The page's open socket that got `ready`, or null. */
function liveSocket(s: Session): SocketRecord | null {
  const r = s.sockets.at(-1);
  return r !== undefined && r.pageClosed === null && r.serverClosed === null && r.frames.some((f) => f.includes('"t":"ready"')) ? r : null;
}

async function send(page: Page, text: string, o: { secret?: boolean; title?: string; file?: { name: string; mimeType: string; buffer: Buffer } } = {}): Promise<string> {
  if (o.file) await page.getByTestId("paste-file-input").setInputFiles(o.file);
  else await page.fill("#paste-text", text);
  if (o.title !== undefined) await page.fill("#paste-title-in", o.title);
  if (o.secret === true) await page.check("#paste-secret");
  await page.getByTestId("paste-send").click();
  const out = page.locator(".paste-out .msg-safe");
  await out.waitFor({ timeout: 60_000 });
  return (await out.textContent()) ?? "";
}

function row(page: Page, heading: string | RegExp) {
  return page.locator('[data-testid="paste-row"]', { has: page.locator(".paste-heading", { hasText: heading }) });
}

/** A valid synthetic PNG of one colour (8-bit RGB). */
function png(w: number, h: number): Buffer {
  const crcTable = Array.from({ length: 256 }, (_, n) => {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    return c >>> 0;
  });
  const crc = (b: Buffer): number => {
    let c = 0xffffffff;
    for (const x of b) c = crcTable[(c ^ x) & 0xff]! ^ (c >>> 8);
    return (c ^ 0xffffffff) >>> 0;
  };
  const chunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, "latin1"), data]);
    const c = Buffer.alloc(4);
    c.writeUInt32BE(crc(td));
    return Buffer.concat([len, td, c]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const row = Buffer.concat([Buffer.from([0]), Buffer.alloc(w * 3, 0x5a)]);
  const raw = Buffer.concat(Array.from({ length: h }, () => row));
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(raw)), chunk("IEND", Buffer.alloc(0))]);
}

async function clipboard(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}

/** Every request is same-origin, in the viewer's allowlist (reads + pastes), without Authorization. */
function assertAllowed(s: Session): void {
  for (const r of s.requests) {
    assert.ok(allowedRequest(r.method, r.url), `request outside the allowlist: ${r.method} ${r.url}`);
    assert.equal(r.headers["authorization"], undefined, `Authorization header on ${r.url}`);
    // Never an item, vault or device write.
    assert.ok(!/\/v1\/(vaults\/[^/]+\/commit|devices|account)/.test(new URL(r.url).pathname) || r.method === "GET", `write outside pastes: ${r.method} ${r.url}`);
  }
  assert.deepEqual(s.problems, []);
}

test("send text and a file; the other device receives them through the socket", async () => {
  await pastePage(a);
  await pastePage(b);
  assert.equal(await b.page.getByTestId("paste-empty").count(), 1);
  // The socket runs under the page's real CSP (connect-src 'self' covers wss to the own host in
  // Chromium; Safari isn't tested here) with no violation.
  for (const s of [a, b]) {
    const doc = s.responses.find((r) => r.url === `${ORIGIN}/`);
    assert.equal(doc?.headers["content-security-policy"], CSP);
    assert.ok(liveSocket(s) !== null);
    assert.deepEqual(s.problems, []);
  }

  const bSock = liveSocket(b)!;
  const nudgesBefore = bSock.frames.filter((f) => f.includes('"t":"paste"')).length;
  assert.equal(await send(a.page, "synthetic paste one"), "Sent.");
  // Own paste at once (§4).
  await row(a.page, "Text").waitFor();
  // The other device: the socket's nudge, then the row (well before the 15 s poll).
  const t0 = Date.now();
  await row(b.page, "Text").waitFor({ timeout: 12_000 });
  assert.ok(Date.now() - t0 < 12_000);
  assert.ok(bSock.frames.filter((f) => f.includes('"t":"paste"')).length > nudgesBefore, "a paste nudge came on the socket");
  // Nudges carry only seq (api §18.5).
  for (const f of bSock.frames) {
    const o = JSON.parse(f) as Record<string, unknown>;
    assert.ok(Object.keys(o).every((k) => ["t", "seq", "token_expires_at"].includes(k)), f);
  }
  assert.match((await row(b.page, "Text").locator(".paste-meta").textContent()) ?? "", /^from .+ · (just now|\d+ min ago) · text, 19 B · expires in 7 d$/);
  assert.equal(await row(b.page, "Text").locator(".paste-text-view").textContent(), "synthetic paste one");

  // Copy (plain paste: copied, not cleared).
  await b.page.evaluate(() => navigator.clipboard.writeText("-"));
  await row(b.page, "Text").getByTestId("paste-copy").click();
  await until(async () => (await clipboard(b.page)) === "synthetic paste one", "the copy");

  // A file (picker), received and saved as a download with the safe name; never opened.
  const bytes = Buffer.from("synthetic file contents\n".repeat(100));
  assert.equal(await send(a.page, "", { file: { name: "../notes.txt", mimeType: "text/plain", buffer: bytes } }), "Sent.");
  const fileRow = row(b.page, "notes.txt");
  await fileRow.waitFor({ timeout: 12_000 });
  const [dl] = await Promise.all([b.page.waitForEvent("download"), fileRow.getByTestId("paste-save").click()]);
  assert.equal(dl.suggestedFilename(), "notes.txt");
  const path = await dl.path();
  assert.ok(path !== null);
  assert.deepEqual(readFileSync(path), bytes);
  assert.equal(b.page.url(), `${ORIGIN}/`, "the page stayed where it was");
});

test("Secret: masked (content and title) until revealed, one-time taken on reveal, gone elsewhere", async () => {
  const secretText = "synthetic-secret-7f3a";
  const title = "Synthetic secret title";
  await send(a.page, secretText, { secret: true, title });
  const r = b.page.locator('[data-testid="paste-row"]', { has: b.page.locator(".paste-heading", { hasText: /^One-time paste from / }) });
  await r.waitFor({ timeout: 12_000 });
  assert.deepEqual(await r.getByTestId("paste-badge").allTextContents(), ["One-time"]);
  let html = await b.page.content();
  assert.ok(!html.includes(secretText) && !html.includes(title), "nothing of the Secret in the DOM before reveal");
  // The sender's own row is masked too (§6), title included.
  const mine = row(a.page, "Secret paste");
  await mine.waitFor();
  assert.equal(await mine.locator(".paste-text-view").textContent(), "••••••");
  assert.ok(!(await a.page.content()).includes(title));

  await r.getByTestId("paste-reveal").click();
  // Revealed: the content for 30 s; the title stays masked (§15; the core never hands it out).
  const shown = row(b.page, "Secret paste");
  await shown.waitFor();
  assert.equal(await shown.getByTestId("paste-revealed").textContent(), secretText);
  assert.deepEqual(await shown.getByTestId("paste-badge").allTextContents(), ["Secret", "One-time, taken"]);
  // Taken: gone from the other device (api §18.4).
  await mine.waitFor({ state: "detached", timeout: 12_000 });
  // Hide (or 30 s, or a view change) masks it again.
  await shown.getByTestId("paste-hide").click();
  await row(b.page, "Secret paste").waitFor();
  html = await b.page.content();
  assert.ok(!html.includes(secretText) && !html.includes(title));
  // Switching to Items and back masks a reveal too.
  await row(b.page, "Secret paste").getByTestId("paste-reveal").click();
  await row(b.page, "Secret paste").getByTestId("paste-revealed").waitFor();
  assert.ok(!(await b.page.content()).includes(title));
  await b.page.getByTestId("tab-items").click();
  await b.page.getByTestId("tab-paste").click();
  await row(b.page, "Secret paste").waitFor();
  assert.equal(await b.page.getByTestId("paste-revealed").count(), 0);
  // Copy of a Secret: in the clipboard, with the 30 s clear note.
  await row(b.page, "Secret paste").getByTestId("paste-copy").click();
  await until(async () => (await clipboard(b.page)) === secretText, "the Secret copy");
  await b.page.locator(".paste-row-out .msg-safe", { hasText: "cleared after 30 seconds" }).waitFor();
  await b.page.evaluate(() => navigator.clipboard.writeText("-"));
});

test("the vault match marks a password Secret on send", async () => {
  const pw = (h.state.items["login"] as unknown as { password: string }).password;
  assert.equal(await send(a.page, pw), "Marked Secret: it matches a vault entry. Sent.");
  const r = b.page.locator('[data-testid="paste-row"]', { has: b.page.locator(".paste-heading", { hasText: /^One-time paste from / }) });
  await r.waitFor({ timeout: 12_000 });
  assert.ok(!(await b.page.content()).includes(pw));
  assert.ok(!(await a.page.content()).includes(pw));
  await r.getByTestId("paste-delete").click();
  await r.getByTestId("paste-delete-confirm").click();
  await r.waitFor({ state: "detached" });
});

test("pin, lifetime and delete reach the other device", async () => {
  await send(a.page, "synthetic pin me", { title: "Pin target" });
  const onB = row(b.page, "Pin target");
  await onB.waitFor({ timeout: 12_000 });
  await onB.getByTestId("paste-pin").click();
  await until(async () => (await onB.getByTestId("paste-badge").allTextContents()).includes("Pinned"), "pinned on B");
  // Pinned sorts first, on both devices (after the nudge on A).
  await until(async () => ((await b.page.locator(".paste-heading").first().textContent()) ?? "") === "Pin target", "pinned first on B");
  await until(async () => ((await a.page.locator(".paste-heading").first().textContent()) ?? "") === "Pin target", "pinned first on A", 12_000);
  // The server caps lifetimes (Strict, D90): "never" isn't offered; the longest choice is.
  assert.equal(await onB.getByTestId("paste-expiry").locator('option[value="never"]').count(), 0);
  await onB.getByTestId("paste-expiry").selectOption("30d");
  await until(async () => ((await onB.locator(".paste-meta").textContent()) ?? "").endsWith("expires in 30 d"), "kept 30 days");
  await until(async () => ((await row(a.page, "Pin target").locator(".paste-meta").textContent()) ?? "").endsWith("expires in 30 d"), "kept 30 days on A", 12_000);
  // Delete on B: gone on A.
  await onB.getByTestId("paste-delete").click();
  await onB.getByTestId("paste-delete-confirm").click();
  await onB.waitFor({ state: "detached" });
  await row(a.page, "Pin target").waitFor({ state: "detached", timeout: 12_000 });
  assertAllowed(a);
  assertAllowed(b);
});

test("Ctrl+V outside a text field fills the composer and doesn't send", async () => {
  const posts = a.requests.filter((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/pastes`).length;
  await a.page.evaluate(() => navigator.clipboard.writeText("synthetic clipboard text"));
  await a.page.locator(".paste-listsec .list-head").click();
  await a.page.keyboard.press("Control+V");
  await until(async () => (await a.page.inputValue("#paste-text")) === "synthetic clipboard text", "the composer filled");
  assert.equal(a.requests.filter((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/pastes`).length, posts);
  await a.page.fill("#paste-text", "");
});

test("nothing of a paste is kept in the browser's storage", async () => {
  for (const s of [a, b]) {
    const kept = await s.page.evaluate(async () => {
      const dbs = (await indexedDB.databases()).map((d) => d.name);
      return { dbs, ls: localStorage.length, caches: (await caches.keys()).length, sw: (await navigator.serviceWorker.getRegistrations()).length };
    });
    assert.deepEqual(kept, { dbs: ["pvault-viewer"], ls: 0, caches: 0, sw: 0 });
    const keys = await s.page.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const r = indexedDB.open("pvault-viewer");
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      const k = await new Promise<string[]>((res) => {
        const r = db.transaction("device").objectStore("device").getAllKeys();
        r.onsuccess = () => res(r.result.map(String));
      });
      db.close();
      return k.sort();
    });
    // The device key, its state, the theme and (once a setting changed) the paste settings: no paste.
    assert.ok(["active", "state", "theme"].every((k) => keys.includes(k)) && keys.every((k) => ["active", "state", "theme", "paste_settings"].includes(k)), keys.join(","));
  }
});

test("images preview as a canvas thumbnail (≤ 256 px); SVG and Secret images don't until revealed", async () => {
  await send(a.page, "", { file: { name: "photo.png", mimeType: "image/png", buffer: png(600, 300) } });
  const r = row(b.page, "photo.png");
  await r.waitFor({ timeout: 12_000 });
  const thumb = r.getByTestId("paste-thumb");
  await thumb.waitFor({ timeout: 20_000 });
  assert.deepEqual(await thumb.evaluate((c) => [(c as HTMLCanvasElement).width, (c as HTMLCanvasElement).height, c.tagName]), [256, 128, "CANVAS"]);
  // An SVG (by its bytes, whatever the MIME) is never decoded: a file to save.
  const svg = Buffer.from('<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"/>');
  await send(a.page, "", { file: { name: "drawing.svg", mimeType: "image/svg+xml", buffer: svg } });
  const sr = row(b.page, "drawing.svg");
  await sr.waitFor({ timeout: 12_000 });
  await b.page.waitForTimeout(500);
  assert.equal(await sr.getByTestId("paste-thumb").count(), 0);
  // A Secret image: "Secret image", no preview until Reveal.
  await send(a.page, "", { secret: true, file: { name: "secret.png", mimeType: "image/png", buffer: png(40, 20) } });
  const once = b.page.locator('[data-testid="paste-row"]', { has: b.page.locator(".paste-heading", { hasText: /^One-time paste from / }) });
  await once.waitFor({ timeout: 12_000 });
  await once.getByTestId("paste-take").click();
  const si = row(b.page, "Secret image");
  await si.waitFor();
  await b.page.waitForTimeout(500);
  assert.equal(await si.getByTestId("paste-thumb").count(), 0, "no preview before reveal");
  await si.getByTestId("paste-reveal").click();
  await si.getByTestId("paste-thumb").waitFor({ timeout: 20_000 });
  assert.deepEqual(await si.getByTestId("paste-thumb").evaluate((c) => [(c as HTMLCanvasElement).width, (c as HTMLCanvasElement).height]), [40, 20]);
  await si.getByTestId("paste-hide").click();
  await b.page.waitForTimeout(200);
  assert.equal(await si.getByTestId("paste-thumb").count(), 0, "gone with the reveal");
  assert.deepEqual(b.problems, []);
});

test("settings: kept per browser in IndexedDB; notifications need the permission; auto-copy on focus", async () => {
  // Denied (headless default): the toggle goes back to off.
  await b.page.click("#paste-set-notify");
  await until(async () => !(await b.page.isChecked("#paste-set-notify")), "the toggle back to off");
  // Granted: on, and stored.
  // (Granting per origin replaces the context-wide grants: the clipboard ones go along.)
  await b.context.grantPermissions(["notifications", "clipboard-read", "clipboard-write"], { origin: ORIGIN });
  await b.page.check("#paste-set-notify");
  await b.page.check("#paste-set-autocopy");
  await b.page.selectOption("#paste-set-lifetime", "1d");
  const stored = async (): Promise<unknown> =>
    b.page.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const r = indexedDB.open("pvault-viewer");
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      const v = await new Promise<unknown>((res) => {
        const r = db.transaction("device").objectStore("device").get("paste_settings");
        r.onsuccess = () => res(r.result);
      });
      db.close();
      return v;
    });
  await until(async () => JSON.stringify(await stored()) === JSON.stringify({ notifications: true, autoCopy: true, defaultLifetime: "1d" }), "the stored settings");
  assert.equal(await b.page.inputValue("#paste-lifetime"), "1d", "the composer follows the new default");
  // Auto-copy: a live text paste from the other device lands on the clipboard (the tab has focus).
  await b.page.bringToFront();
  await b.page.evaluate(() => navigator.clipboard.writeText("-"));
  await send(a.page, "synthetic auto copy");
  await until(async () => (await clipboard(b.page)) === "synthetic auto copy", "the auto-copy", 15_000);
  // Kept across a reload (a new sign-in).
  await b.page.reload();
  await b.page.locator("form.form").waitFor();
  await login(b.page, h.mp);
  await pastePage(b);
  assert.equal(await b.page.isChecked("#paste-set-notify"), true);
  assert.equal(await b.page.isChecked("#paste-set-autocopy"), true);
  assert.equal(await b.page.inputValue("#paste-set-lifetime"), "1d");
  // Off again for the tests after this one.
  await b.page.uncheck("#paste-set-autocopy");
  await b.page.uncheck("#paste-set-notify");
  await b.page.selectOption("#paste-set-lifetime", "7d");
});

test("the socket reconnects after each token refresh, and the new socket delivers", async () => {
  // A's page on a fake clock: an hour of socket and refresh timers in a few seconds.
  await a.context.clock.install();
  await a.page.reload();
  await a.page.locator("form.form").waitFor();
  await login(a.page, h.mp);
  await pastePage(a);
  const first = a.sockets.length - 1;
  const refreshes = (): number => a.requests.filter((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/session/refresh`).length;
  const before = refreshes();
  // A minute at a time, with an `alive` frame each step (the server's are on the real clock), until
  // the 5-minute token is refreshed.
  for (let i = 0; i < 8 && refreshes() === before; i++) {
    await a.context.clock.fastForward(60_000);
    a.injectFrame('{"t":"alive"}');
    await a.page.waitForTimeout(200);
  }
  assert.ok(refreshes() > before, "the token was refreshed");
  // The page's 1 s tick sees the newer token and reconnects after the 1 s minimum (§14), on its clock.
  for (let i = 0; i < 10 && a.sockets.length <= first + 1; i++) {
    await a.context.clock.fastForward(1_100);
    await a.page.waitForTimeout(200);
  }
  await until(() => a.sockets.length > first + 1, "a new socket after the refresh", 5_000);
  assert.equal(a.sockets[first]!.pageClosed, 1000, "the page closed the old socket itself (not the 90 s deadline)");
  const fresh = a.sockets.at(-1)!;
  await until(() => fresh.frames.some((f) => f.includes('"t":"ready"')), "ready on the new socket");
  // The new socket delivers.
  await send(b.page, "synthetic after refresh", { title: "After refresh" });
  await row(a.page, "After refresh").waitFor({ timeout: 12_000 });
  assert.ok(fresh.frames.some((f) => f.includes('"t":"paste"')));
  assertAllowed(a);
});

test("polling fallback: with the socket refused, the list is polled every 15 s", async () => {
  b.refuseSockets(true);
  await b.page.reload();
  await b.page.locator("form.form").waitFor();
  await login(b.page, h.mp);
  const since = b.sockets.length;
  const lists = (): number => b.requests.filter((r) => r.method === "GET" && r.url === `${ORIGIN}/v1/pastes`).length;
  await pastePage(b, { socket: false });
  const listsAfterOpen = lists();
  await send(a.page, "synthetic polled", { title: "Polled" });
  await row(b.page, "Polled").waitFor({ timeout: 25_000 });
  assert.ok(lists() > listsAfterOpen, "found by a poll");
  assert.ok(b.sockets.length > since, "the page did try the socket");
  assert.ok(b.sockets.slice(since).every((r) => !r.upstreamOpen), "no socket was ever live");
  b.refuseSockets(false);
  assertAllowed(b);
});
