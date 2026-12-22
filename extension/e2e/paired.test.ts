// D65 paired mode against a fake desktop daemon (fake-daemon.ts: protocol v2 with pairing v2.1/v2.2,
// real P-256 keys and signature checks) behind the fake native host: pairing (happy path with code 2,
// every refusal, an unsigned or wrongly signed `paired`, a wrong code 2), paired fill
// with values from the daemon, origin scoping on copy, lock follow + "Unlock in the desktop app",
// a tampered daemon signature, pairing_removed, and switching an enrolled standalone browser over.
// The real server (ext-harness) runs too, but paired mode never talks to it.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type ChromeLike, type Vault, startVault } from "./flows.js";
import { ICON_LOGIN_PAGE, html, solidPng } from "./sites.js";
import { shot, siteTheme } from "./shots.js";

const VID = "dmF1bHQtMQ";
const IID = "aXRlbS0x";
const PASSWORD = "synthetic-Paired-7q!x";
const CRED = "Y3JlZC1wYWlyZWQ";

// A passkey sign-in on login.example.test (paired: the daemon answers, the fake one here).
const PK_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Paired passkey</title></head><body><h1>Paired passkey</h1>
<script>
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
window.signIn = () => navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "example.test", userVerification: "discouraged" } })
  .then((c) => "credential:" + b64u(c.rawId), (e) => "error:" + e.name);
</script></body></html>`;

/** Authenticator data for `rp` (UP, `uv`, BE, BS), counter 0. */
function authData(rp: string, uv: boolean): string {
  const flags = 0x01 | 0x08 | 0x10 | (uv ? 0x04 : 0);
  return Buffer.concat([createHash("sha256").update(rp).digest(), Buffer.from([flags]), Buffer.alloc(4)]).toString("base64url");
}

/**
 * A synthetic AuthenticationResponseJSON (the page only reads rawId; the extension checks rpIdHash, UV
 * and the credential id before passing it on, review B C3; nothing verifies the signature).
 */
function assertion(rp = "example.test", uv = true): string {
  return JSON.stringify({
    id: CRED,
    rawId: CRED,
    type: "public-key",
    authenticatorAttachment: "platform",
    clientExtensionResults: {},
    response: { clientDataJSON: "e30", authenticatorData: authData(rp, uv), signature: "AAAA", userHandle: "dXNlcg" },
  });
}
const ASSERTION = assertion();

type V = Awaited<ReturnType<Vault["view"]>> & { mode?: string; pairedLabel?: string | null; desktopLink?: string | null };

function matchFor(host: string): (f: Record<string, unknown>) => { result: unknown } {
  return (f) => {
    const ok = typeof f["url"] === "string" && new URL(f["url"]).hostname === host;
    return {
      result: {
        matches: ok
          ? [{ vault_id: VID, item_id: IID, title: "Paired Login", username: "paired@example.test", tier: "exact_host", flags: {}, has_totp: false, sensitive: false }]
          : [],
        siblings: [],
        context_warning: null,
      },
    };
  };
}

/** Seeds the fake daemon's answers: one login for login.example.test, origin-scoped values. */
function seedDaemon(d: FakeDaemon): void {
  d.answers["match"] = matchFor("login.example.test");
  d.answers["fill_values"] = (f) =>
    new URL(String(f["url"])).hostname === "login.example.test" ? { result: { username: "paired@example.test", password: PASSWORD } } : { error: "no_match" };
  d.answers["copy_value"] = (f) =>
    new URL(String(f["url"])).hostname === "login.example.test" || f["approve"] === true ? { result: { value: PASSWORD } } : { error: "origin_mismatch" };
  d.answers["passkey_get_candidates"] = () => ({
    result: {
      rp_id: "example.test",
      uv_required: false,
      candidates: [{ vault_id: VID, item_id: IID, credential_id: CRED, user_name: "paired@example.test", user_display_name: "", title: "Paired Login", sensitive: false }],
    },
  });
  d.answers["search"] = () => ({ result: [{ vault_id: VID, item_id: IID, title: "Paired Login", username: "paired@example.test", hosts: ["login.example.test"], has_totp: false }] });
}

async function view(v: Vault): Promise<V> {
  return (await v.view()) as V;
}

async function waitView(v: Vault, pred: (x: V) => boolean, what: string, ms = 15_000): Promise<V> {
  const end = Date.now() + ms;
  for (;;) {
    const x = await view(v);
    if (pred(x)) return x;
    if (Date.now() > end) throw new Error(`${what}: view is ${JSON.stringify(x)}`);
    await new Promise((r) => setTimeout(r, 150));
  }
}

async function localStorageOf(v: Vault): Promise<Record<string, unknown>> {
  return v.sw.evaluate(() => (globalThis as unknown as ChromeLike).chrome.storage.local.get(null));
}

/** Setup tab → "Use the desktop app" → code shown; returns the page and the code. */
async function startPairing(v: Vault, d: FakeDaemon, page?: Page): Promise<{ page: Page; code: string }> {
  const p = page ?? (await v.openSetup());
  if (!page) {
    await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
    await p.getByTestId("pair-start").click();
  }
  const codeEl = p.getByTestId("pair-code");
  await codeEl.waitFor({ state: "visible", timeout: 15_000 });
  const code = (await codeEl.textContent()) ?? "";
  // v2.1: the code is shown only after the reveal; the daemon raises its prompt once it checked it.
  await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_begin + pair_reveal");
  // Review D65D-1: the label is one of the fixed set (the fake daemon refuses any other); the test
  // browser is Playwright's Chromium (brands without "Google Chrome").
  assert.match(d.pending?.label ?? "", /^(Edge|Chrome|Chromium|Brave) on Linux$/);
  await p.getByTestId("pair-only-if-asked").getByText("Only continue if the Password Vault window asked you for this code.").waitFor({ timeout: 5_000 });
  return { page: p, code };
}

/**
 * v2.2: after the desktop app's `paired`, the setup page asks for the code 2 its prompt shows; the owner
 * types `typed` (default: the right one, in lower case).
 */
async function typeCode2(page: Page, d: FakeDaemon, typed?: string): Promise<void> {
  await page.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
  await page
    .getByTestId("pair-code2-text")
    .getByText("Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering.", { exact: true })
    .waitFor({ timeout: 5_000 });
  const code2 = d.pending?.code2 ?? "";
  assert.match(code2, /^[0-9A-Z]{6}$/, "the daemon's prompt shows code 2");
  await page.getByTestId("pair-code2").fill(typed ?? code2.toLowerCase());
  await page.getByTestId("pair-confirm").click();
}

async function pair(v: Vault, d: FakeDaemon): Promise<void> {
  const { page, code } = await startPairing(v, d);
  assert.equal(code, d.pending!.code, "the code shown is the one the daemon computes");
  assert.equal(d.typeCode(code), "paired");
  assert.equal(d.pairings.size, 0, "v2.2: not stored before pair_confirm");
  await typeCode2(page, d);
  await page.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
  await page.close();
}

describe("paired with the desktop app (D65)", () => {
  const d = new FakeDaemon();
  seedDaemon(d);
  let v: Vault;

  before(async () => {
    v = await startVault({
      nativeDaemon: d,
      routes: {
        "/pk": html(PK_PAGE),
        "/iconlogin": html(ICON_LOGIN_PAGE),
        "/done": html("<!doctype html><title>Done</title><p>Signed in.</p>"),
        "/favicon.png": (_req, res) => {
          res.writeHead(200, { "content-type": "image/png" });
          res.end(solidPng(20, 160, 90, 64));
        },
      },
    });
  });

  after(async () => {
    await v?.close();
  });

  it("the desktop app not running: the setup tab still offers it, and pairing says 'Start the desktop app' at once", async () => {
    d.running = false;
    try {
      const p = await v.openSetup();
      await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
      await p.getByTestId("pair-start").click();
      const failed = p.getByTestId("pair-failed");
      await failed.waitFor({ state: "visible", timeout: 10_000 });
      assert.equal(await failed.getAttribute("data-error"), "desktop_not_running");
      assert.match((await failed.textContent()) ?? "", /Start the desktop app/);
      assert.ok(d.helloWhileDown >= 2, "the probe and the pairing each got the daemon-less welcome");
      await p.close();
    } finally {
      d.running = true;
    }
  });

  it("first run offers the desktop app; each refusal is explained", async () => {
    const texts: Record<string, RegExp> = {
      denied: /declined in the desktop app/,
      no_touch: /No security key touch/,
      timeout: /didn't confirm in time/,
      locked: /desktop app is locked/,
    };
    let page: Page | undefined;
    for (const [reason, text] of Object.entries(texts)) {
      const s = await startPairing(v, d, page);
      page = s.page;
      d.refuse(reason);
      const failed = page.getByTestId("pair-failed");
      await failed.waitFor({ state: "visible", timeout: 15_000 });
      assert.equal(await failed.getAttribute("data-error"), `pair_refused_${reason}`);
      assert.match((await failed.textContent()) ?? "", text);
      await page.getByTestId("pair-again").click();
    }
    // v2.1: an unsigned `paired`, and one signed by another key, pin nothing.
    for (const sig of ["none", "wrong"] as const) {
      d.pairedSig = sig;
      const s = await startPairing(v, d, page);
      assert.equal(d.typeCode(s.code), "paired");
      const failed = page!.getByTestId("pair-failed");
      await failed.waitFor({ state: "visible", timeout: 15_000 });
      assert.equal(await failed.getAttribute("data-error"), "pair_unverified");
      assert.equal((await localStorageOf(v))["pv_pairing"], undefined, "nothing pinned");
      assert.equal((await view(v)).alert, "pair_unverified");
      await page!.getByTestId("pair-again").click();
    }
    d.pairedSig = "ok";
    d.pairings.clear();
    // v2.2: a wrong code 2 typed here abandons the pairing on both sides; nothing pinned.
    {
      const s = await startPairing(v, d, page);
      assert.equal(d.typeCode(s.code), "paired");
      const aborts = d.aborts;
      await typeCode2(page!, d, "ZZZZZZ");
      const failed = page!.getByTestId("pair-failed");
      await failed.waitFor({ state: "visible", timeout: 15_000 });
      assert.equal(await failed.getAttribute("data-error"), "pair_code_mismatch");
      // Lead decision 1 (v2.2): one wrong code abandons; the no-window warning stays on screen.
      assert.equal(await failed.getByRole("alert").textContent(), "Doesn't match. Pairing stopped; start again.");
      await failed
        .getByTestId("pair-code2-text")
        .getByText("Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering.", { exact: true })
        .waitFor({ timeout: 5_000 });
      assert.equal(await page!.getByTestId("pair-confirm").count(), 0, "no Pair button after the wrong code");
      await d.waitFor(() => d.aborts === aborts + 1, 5_000, "pair_abort");
      assert.equal(d.pairings.size, 0);
      assert.equal((await localStorageOf(v))["pv_pairing"], undefined, "nothing pinned");
      await page!.getByTestId("pair-again").click();
    }
    // Wrong code three times in the desktop prompt.
    const s = await startPairing(v, d, page);
    assert.equal(d.typeCode("WRONG1"), "wrong");
    assert.equal(d.typeCode("WRONG2"), "wrong");
    assert.equal(d.typeCode("WRONG3"), "refused");
    await s.page.getByTestId("pair-failed").waitFor({ state: "visible", timeout: 15_000 });
    assert.match((await s.page.getByTestId("pair-failed").textContent()) ?? "", /typed wrong/);
    // The daemon locked: pair_begin itself is refused.
    d.unlocked = false;
    await s.page.getByTestId("pair-again").click();
    await s.page.getByTestId("pair-failed").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await s.page.getByTestId("pair-failed").getAttribute("data-error"), "pair_refused_locked");
    d.unlocked = true;
    await s.page.close();
    assert.equal((await view(v)).state, "no_device");
    assert.equal(d.pairings.size, 0);
  });

  it("the daemon's pairing cool-down: refused at once, the minutes left shown, nothing else sent", async () => {
    const cases: Array<[number | null, string]> = [
      [300, "Too many pairing attempts; try again in 5 min"],
      [61, "Too many pairing attempts; try again in 2 min"],
      [null, "Too many pairing attempts; try again later."],
    ];
    try {
      for (const [retry, text] of cases) {
        d.pairCooldown = { retryAfterS: retry };
        const from = d.log.length;
        const p = await v.openSetup();
        await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
        await p.getByTestId("pair-start").click();
        const failed = p.getByTestId("pair-failed");
        await failed.waitFor({ state: "visible", timeout: 15_000 });
        assert.equal(await failed.getAttribute("data-error"), "pair_refused_cooldown");
        assert.equal(await failed.getByRole("alert").textContent(), text);
        assert.equal(await p.getByTestId("pair-code").count(), 0, "no code shown");
        // With the seconds left, Start again waits for the cool-down; without, it stays usable.
        assert.equal(await p.getByTestId("pair-again").isDisabled(), retry !== null);
        // Nothing after the refused pair_begin: no reveal, no retry.
        await new Promise((r) => setTimeout(r, 1_500));
        const sent = d.log.slice(from).map((x) => x.msg["type"]);
        assert.equal(sent.filter((t) => t === "pair_begin").length, 1, `one pair_begin: ${sent.join(",")}`);
        assert.ok(!sent.includes("pair_reveal"), `no pair_reveal: ${sent.join(",")}`);
        assert.equal(sent.at(-1), "pair_begin", `nothing after pair_begin: ${sent.join(",")}`);
        assert.equal(d.pending, null);
        assert.equal((await localStorageOf(v))["pv_pairing"], undefined, "nothing pinned");
        await p.close();
      }
    } finally {
      d.pairCooldown = null;
    }
    assert.equal((await view(v)).state, "no_device");
    assert.equal(d.pairings.size, 0);
  });

  it("design v3 popup, first run: the desktop app is the recommended card, both open a setup tab", async () => {
    const popup = await v.openPopup();
    const desk = popup.getByTestId("setup-desktop");
    await desk.waitFor({ state: "visible", timeout: 10_000 });
    assert.match((await desk.textContent()) ?? "", /^Use the desktop app on this computerRECOMMENDED/);
    assert.equal(await popup.getByTestId("setup").count(), 1);
    await popup.getByText("Both open a setup tab.").waitFor({ timeout: 5_000 });
    await shot(popup, "09-not-set-up-desktop");
    // The card opens setup.html#pair, which starts the pairing at once (code 1 after the reveal), with
    // the first-run choice as the way back.
    const tab = v.context.waitForEvent("page", { predicate: (p) => p.url().includes("/pages/setup.html#pair"), timeout: 10_000 });
    await desk.click();
    const setup = await tab;
    await setup.getByTestId("pair-code").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await setup.getByTestId("setup-choice").count(), 0, "no choice screen first");
    await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_begin + pair_reveal");
    await setup.getByTestId("pair-cancel").click();
    await setup.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 10_000 });
    await d.waitFor(() => d.pending === null, 5_000, "pairing cancelled");
    await setup.close();
    await popup.close().catch(() => undefined);
  });

  it("pairs: no username or MP, ends unlocked with the daemon; no key material in storage.session", async () => {
    await pair(v, d);
    const x = await waitView(v, (y) => y.state === "unlocked", "unlocked after pairing");
    assert.equal(x.mode, "paired");
    assert.equal(x.pairedLabel, "Chromium on Linux");
    assert.equal(x.desktopLink, "authenticated");
    assert.equal(d.pairings.size, 1);
    const local = await localStorageOf(v);
    assert.ok(local["pv_pairing"], "pairing stored in storage.local");
    assert.equal(local["pv_device"], undefined, "no standalone device");
    const sessionDump = JSON.stringify(await v.sessionStorage());
    assert.ok(!sessionDump.includes(d.daemonKey.toString("base64url")), "daemon key not in storage.session");
    const pid = (local["pv_pairing"] as Record<string, string>)["pairingId"]!;
    assert.ok(!sessionDump.includes(pid), "pairing id not in storage.session");
    // The popup: no MP field, the paired status.
    const popup = await v.openPopup();
    await popup.getByTestId("paired-status").getByText("Paired with the desktop app (Chromium on Linux)").waitFor({ timeout: 10_000 });
    assert.equal(await popup.getByTestId("mp").count(), 0);
    await popup.close();
  });

  it("fills a seeded site with values from the daemon", async () => {
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    const top = popup.getByTestId("frame-top");
    await top.getByTestId("fill").click({ timeout: 15_000 });
    await page.waitForFunction((pw) => (document.querySelector("input[name=password]") as HTMLInputElement).value === pw, PASSWORD, { timeout: 15_000 });
    assert.equal(await page.inputValue("input[name=email]"), "paired@example.test");
    const req = d.log.find((l) => l.msg["type"] === "fill_values")!.msg;
    assert.equal(new URL(String(req["url"])).hostname, "login.example.test");
    assert.equal(req["vault_id"], VID);
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("item icons paired: a fill sends set_item_icon (the daemon decides); the match row and the search row draw item_icons' RGBA", async () => {
    const page = await v.openSite("https", "login.example.test", "/iconlogin");
    await page.waitForTimeout(1_500);
    let popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("fill").click({ timeout: 15_000 });
    await page.waitForFunction((pw) => (document.querySelector("input[name=password]") as HTMLInputElement).value === pw, PASSWORD, { timeout: 15_000 });
    await d.waitFor(() => d.setItemIconRequests.length > 0, 10_000, "set_item_icon");
    const req = d.setItemIconRequests[0]!;
    assert.equal(req.itemId, IID);
    assert.equal(new URL(req.pageUrl).hostname, "login.example.test");
    assert.match(req.pngB64, /^[A-Za-z0-9_-]+$/, "base64url without padding");
    const png = Buffer.from(req.pngB64, "base64url");
    assert.deepEqual([...png.subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47], "the browser's _favicon PNG");
    assert.ok(png.length <= 32 * 1024);
    const sent = d.log.find((l) => l.msg["type"] === "set_item_icon")!.msg;
    assert.deepEqual(Object.keys(sent).sort(), ["id", "item_id", "page_url", "png", "type", "vault_id"]);
    await popup.close().catch(() => undefined);

    // Display: the search row's icon key → item_icons → canvas.
    const search = d.answers["search"];
    d.answers["search"] = () => ({ result: [{ vault_id: VID, item_id: IID, title: "Paired Login", username: "paired@example.test", hosts: ["login.example.test"], has_totp: false, icon: "cd".repeat(32) }] });
    d.icons.set(IID, Buffer.alloc(64 * 64 * 4, 77).toString("base64url"));
    try {
      // icons-display-fix (owner 2026-11-19): the popup's list for this page (the match rows) draws the
      // stored icon, asked by item (the match list carries no key).
      const fromLog = d.log.length;
      popup = await v.openPopup(page);
      const matchIcon = popup.getByTestId("frame-top").getByTestId("match").first().getByTestId("item-icon");
      await matchIcon.waitFor({ state: "visible", timeout: 10_000 });
      assert.equal(await matchIcon.getAttribute("data-icon-px"), "64");
      const askedByMatch = d.log.slice(fromLog).filter((l) => l.msg["type"] === "item_icons");
      assert.ok(askedByMatch.some((l) => JSON.stringify(l.msg["items"]) === JSON.stringify([{ vault_id: VID, item_id: IID }])), "item_icons by item");
      await popup.getByTestId("search").fill("Paired");
      const row = popup.getByTestId("result").first();
      await row.getByTestId("item-icon").waitFor({ state: "visible", timeout: 10_000 });
      assert.equal(await row.getByTestId("item-icon").getAttribute("data-icon-px"), "64", "item_icons' 64×64 {width, height, rgba}");
      const asked = d.log.filter((l) => l.msg["type"] === "item_icons").at(-1)!.msg;
      assert.deepEqual(asked["items"], [{ vault_id: VID, item_id: IID }]);
      await popup.close();
    } finally {
      if (search) d.answers["search"] = search;
      d.icons.clear();
    }
    await page.close();
  });

  it("item icons paired (icons-capture-fix): a save of a new login sends set_item_icon for the saved item and its page", async () => {
    // A new item id: the fill test above already wrote IID within the fake daemon's 60 s limit.
    const savedId = "aXRlbS1zYXZlZA";
    const prev = { find: d.answers["find_for_save"], save: d.answers["save_login"] };
    d.answers["find_for_save"] = () => ({ result: { action: "new" } });
    d.answers["save_login"] = () => ({ result: { vault_id: VID, item_id: savedId } });
    const from = d.setItemIconRequests.length;
    try {
      const page = await v.openSite("https", "login.example.test", "/iconlogin");
      // Let the browser load and cache the page's favicon.
      await page.waitForTimeout(1_500);
      await page.locator('input[type="email"]').fill("new-paired@example.test");
      await page.locator('input[type="password"]').fill("synthetic-Paired-save-1");
      await Promise.all([page.waitForURL(/\/done$/, { timeout: 30_000 }), page.getByRole("button", { name: "Sign in" }).click()]);
      const deadline = Date.now() + 15_000;
      let bar = page.frames().find((x) => x.url().includes("/notify.html"));
      while (!bar && Date.now() < deadline) {
        await page.waitForTimeout(150);
        bar = page.frames().find((x) => x.url().includes("/notify.html"));
      }
      assert.ok(bar, "the save bar");
      await bar.getByTestId("message").waitFor({ state: "visible", timeout: 15_000 });
      assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "new");
      await page.waitForTimeout(800);
      await bar.getByTestId("save").click();
      await d.waitFor(() => d.log.some((l) => l.msg["type"] === "save_login"), 15_000, "save_login");
      await d.waitFor(() => d.setItemIconRequests.length > from, 15_000, "set_item_icon after the save");
      const req = d.setItemIconRequests[from]!;
      assert.equal(req.itemId, savedId);
      assert.equal(new URL(req.pageUrl).pathname, "/iconlogin", "the page the login was typed on");
      assert.deepEqual([...Buffer.from(req.pngB64, "base64url").subarray(0, 4)], [0x89, 0x50, 0x4e, 0x47]);
      await page.close();
    } finally {
      if (prev.find) d.answers["find_for_save"] = prev.find;
      else delete d.answers["find_for_save"];
      if (prev.save) d.answers["save_login"] = prev.save;
      else delete d.answers["save_login"];
    }
  });

  it("design v3 popup, paired: Connected, and the footer's 'Open desktop app' sends open_app (ok, unsupported, busy)", async () => {
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    await popup.getByTestId("frame-top").getByTestId("fill").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await popup.getByTestId("status-chip").textContent(), "Connected");
    await shot(popup, "08-paired-home");
    const note = popup.getByTestId("footer-note");
    const before = d.openAppRequests;
    await popup.getByTestId("open-app").click();
    await d.waitFor(() => d.openAppRequests === before + 1, 10_000, "open_app");
    // Lead decision 6: `{"type":"open_app","id":N}`, nothing else.
    assert.deepEqual(Object.keys(d.log.filter((l) => l.msg["type"] === "open_app").at(-1)!.msg).sort(), ["id", "type"]);
    await note.getByText("Password Vault is opening on this computer.").waitFor({ timeout: 10_000 });
    try {
      d.openAppError = "unsupported";
      await popup.getByTestId("open-app").click();
      await note.getByText("Open Password Vault yourself.").waitFor({ timeout: 10_000 });
      // `busy` (asked again within 2 s): no error shown, the first request is already opening it.
      d.openAppError = "busy";
      await popup.getByTestId("open-app").click();
      await popup.waitForTimeout(500);
      assert.equal(await note.textContent(), "Opening Password Vault…");
      assert.equal(await note.evaluate((n) => n.classList.contains("dng")), false);
    } finally {
      d.openAppError = null;
    }
    await popup.close();
    await page.close();
  });

  it("account theme paired: read from the daemon's status, Settings → Theme sends set_theme", async () => {
    d.theme = "signal";
    // The popup opening asks `status` again: the daemon's theme reaches the cache.
    const p0 = await v.openPopup();
    const deadline = Date.now() + 10_000;
    while ((await localStorageOf(v))["pv_theme"] !== "signal") {
      if (Date.now() > deadline) throw new Error("theme from status not cached");
      await new Promise((r) => setTimeout(r, 100));
    }
    await p0.waitForFunction(() => document.documentElement.getAttribute("data-theme") === "signal", undefined, { timeout: 10_000 });
    await p0.close();
    const popup = await v.openPopup();
    await popup.getByTestId("theme-graphite").click();
    await popup.waitForFunction(() => document.querySelector('[data-testid="theme-graphite"]')?.getAttribute("aria-pressed") === "true", undefined, { timeout: 10_000 });
    const end = Date.now() + 10_000;
    while ((await localStorageOf(v))["pv_theme"] !== "graphite") {
      if (Date.now() > end) throw new Error("set_theme not cached");
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(d.theme, "graphite");
    assert.ok(d.setThemeRequests >= 1);
    assert.ok(await popup.getByTestId("theme-error").isHidden());
    await popup.close();
  });

  it("D72 Paste paired: the list from paste_list, a send through paste_send (+ paste_pin), copy through paste_get; pastes_changed refreshes", async () => {
    const PID = "cGFzdGVwYXN0ZXBhc3RlMQ";
    const summary = (o: Record<string, unknown>) => ({
      paste_id: PID,
      sender_device_id: "bGFwdG9wbGFwdG9wbGFwdG8",
      sender_name: "Laptop",
      from_this_device: false,
      target_device_id: null,
      target_name: null,
      to_this_device: false,
      created_at: Date.now() - 60_000,
      expires_at: null,
      pinned: false,
      one_time: false,
      taken: false,
      state: "opened",
      unreadable: null,
      secret: false,
      kind: "text",
      size: 11,
      title: null,
      file_name: null,
      mime: null,
      preview: "hello paste",
      preview_truncated: false,
      page_url: null,
      link: false,
      source: "typed",
      ...o,
    });
    let entries: unknown[] = [summary({})];
    const sent: Array<Record<string, unknown>> = [];
    d.answers["paste_list"] = () => ({ result: { state: "ready", live: true, seq: 1, max_file_bytes: 1000, entries } });
    d.answers["paste_send"] = (f) => {
      sent.push(f);
      return { result: { paste: summary({ paste_id: "c2VudHNlbnRzZW50c2VudDE", from_this_device: true, preview: String(f["text"]) }), auto_secret: false } };
    };
    d.answers["paste_pin"] = (f) => ({ result: summary({ paste_id: f["paste_id"], pinned: true }) });
    d.answers["paste_get"] = (f) => ({ result: { paste_id: f["paste_id"], text: "hello paste", secret: false } });
    d.answers["paste_devices"] = () => ({
      result: {
        device_id: "dGhpc3RoaXN0aGlzdGhpczE",
        devices: [
          { device_id: "dGhpc3RoaXN0aGlzdGhpczE", name: "Desk", platform: "linux" },
          { device_id: "bGFwdG9wbGFwdG9wbGFwdG8", name: "Laptop", platform: "linux" },
        ],
      },
    });
    const popup = await v.openPopup();
    await popup.getByTestId("tab-paste").click();
    const row = popup.getByTestId("paste-row").first();
    await row.getByText("hello paste").waitFor({ timeout: 15_000 });
    assert.match((await row.textContent()) ?? "", /from Laptop/);
    assert.equal(await popup.getByTestId("paste-pick-file").count(), 0, "files go through the desktop app");
    // Targets from the desktop app's paste_devices (api §18.5a); this computer isn't one.
    const target = popup.getByTestId("paste-target");
    await target.locator("option", { hasText: "To Laptop" }).waitFor({ state: "attached", timeout: 15_000 });
    assert.deepEqual(await target.locator("option").allTextContents(), ["To all my devices", "To Laptop"]);
    // Send, pinned, to the laptop: paste_send (lifetime left to the desktop app's default) then paste_pin.
    await target.selectOption({ label: "To Laptop" });
    await popup.getByTestId("paste-text").fill("from the browser");
    await popup.getByTestId("paste-pin").check();
    await popup.getByTestId("paste-send").click();
    await popup.getByTestId("paste-sent").waitFor({ timeout: 15_000 });
    assert.deepEqual(sent, [{ secret: false, once: false, target: "bGFwdG9wbGFwdG9wbGFwdG8", text: "from the browser" }]);
    assert.ok(d.log.some((l) => l.msg["type"] === "paste_pin"));
    // Copy: paste_get with reveal, the value through the extension's copy path.
    await row.getByTestId("paste-copy").click();
    await popup.getByTestId("paste-status").getByText(/Copied/).waitFor({ timeout: 15_000 });
    const get = d.log.filter((l) => l.msg["type"] === "paste_get").at(-1)!.msg;
    assert.equal(get["reveal"], true);
    // The desktop app's `pastes_changed`: the open popup lists again.
    entries = [summary({ paste_id: "bmV3bmV3bmV3bmV3bmV3bjE", preview: "a new one" }), ...entries];
    d.event("pastes_changed");
    await popup.getByTestId("paste-list").getByText("a new one").waitFor({ timeout: 15_000 });
    await popup.close();
  });

  it("D116: a copy for another site asks here first, then goes to the desktop app with `approve`", async () => {
    const page = await v.openSite("https", "other.example.test");
    const popup = await v.openPopup(page);
    await popup.getByTestId("search").fill("Paired");
    // Design v3: copies live in the item quick view (a click on the row).
    await popup.getByTestId("result").first().getByTestId("row-open").click({ timeout: 15_000 });
    const item = popup.getByTestId("item-view");
    await item.getByTestId("copy-password").click({ timeout: 15_000 });
    const anyway = item.getByTestId("copy-anyway");
    await anyway.waitFor({ timeout: 15_000 });
    const last = () => d.log.filter((l) => l.msg["type"] === "copy_value").at(-1)!.msg;
    assert.equal(new URL(String(last()["url"])).hostname, "other.example.test");
    assert.equal("approve" in last(), false, "nothing is approved before the question");
    await shot(popup, "copy-anyway");
    await item.getByTestId("copy-anyway-yes").click();
    await item.getByTestId("copy-status").getByText(/copied/i).waitFor({ timeout: 15_000 });
    assert.equal(last()["approve"], true);
    // Refused in the desktop app: said so, nothing copied.
    d.answers["copy_value"] = () => ({ error: "origin_mismatch" });
    await item.getByTestId("copy-password").click();
    await item.getByTestId("copy-anyway-yes").click({ timeout: 15_000 });
    await item.getByTestId("copy-status").getByText(/wasn't approved/).waitFor({ timeout: 15_000 });
    seedDaemon(d);
    await popup.close();
    await page.close();
  });

  it("follows the daemon's lock; 'Unlock in the desktop app' → unlocked event → fill works", async () => {
    d.setUnlocked(false);
    await v.waitForWiped();
    assert.equal((await view(v)).lockReason, "daemon_locked");
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    // Design v3 "Paired · locked": no MP field, no footer, the outline mark, Enter = unlock there.
    const unlockBtn = popup.getByTestId("unlock-desktop");
    await unlockBtn.waitFor({ timeout: 10_000 });
    assert.match((await unlockBtn.textContent()) ?? "", /^Unlock in Password VaultEnter$/);
    assert.equal(await popup.getByTestId("status-chip").textContent(), "Locked");
    assert.equal(await popup.getByTestId("mp").count(), 0);
    assert.equal(await popup.locator("footer").count(), 0);
    await popup.getByText("Opens the desktop prompt. Nothing is typed here.").waitFor({ timeout: 5_000 });
    await shot(popup, "10-paired-locked");
    assert.equal(await popup.evaluate(() => document.activeElement?.getAttribute("data-testid")), "unlock-desktop");
    await popup.keyboard.press("Enter");
    await d.waitFor(() => d.unlockRequests === 1, 10_000, "unlock_request");
    d.setUnlocked(true);
    await popup.locator('main[data-state="unlocked"]').waitFor({ state: "visible", timeout: 15_000 });
    await popup.getByTestId("frame-top").getByTestId("fill").click({ timeout: 15_000 });
    await page.waitForFunction((pw) => (document.querySelector("input[name=password]") as HTMLInputElement).value === pw, PASSWORD, { timeout: 15_000 });
    await popup.close().catch(() => undefined);
    await page.close();
  });

  it("D115 §13.4: Unlock in the locked in-page menu opens the desktop prompt; the page learns nothing", async () => {
    d.setUnlocked(false);
    await v.waitForWiped();
    const page = await v.openSite("https", "login.example.test");
    try {
      const field = page.locator("input[name=email]");
      await field.click();
      await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 15_000 });
      await page.waitForTimeout(800);
      const box = (await field.boundingBox())!;
      await page.mouse.click(box.x + box.width - 6 - 13, box.y + box.height / 2);
      await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
      let f = page.frames().find((x) => x.url().endsWith("/inline.html"));
      for (let i = 0; !f && i < 100; i++) {
        await page.waitForTimeout(100);
        f = page.frames().find((x) => x.url().endsWith("/inline.html"));
      }
      assert.ok(f, "the menu's frame");
      const before = d.unlockRequests;
      await f.getByTestId("inline-unlock").waitFor({ timeout: 10_000 });
      assert.equal(await f.locator("input").count(), 0, "nothing to type into");
      await page.waitForTimeout(800);
      await shot(page, "inline-locked");
      await f.getByTestId("inline-unlock").click();
      await d.waitFor(() => d.unlockRequests === before + 1, 10_000, "unlock_request");
      await f.getByTestId("inline-locked").getByText("Unlock in the desktop app's prompt.").waitFor({ timeout: 10_000 });
    } finally {
      d.setUnlocked(true);
      await waitView(v, (x) => x.state === "unlocked", "unlocked again");
      await page.close();
    }
  });

  it("the popup's Lock locks the desktop app too", async () => {
    const popup = await v.openPopup();
    await popup.getByTestId("lock").click();
    await v.waitForWiped();
    assert.equal(d.unlocked, false);
    await popup.close();
    d.setUnlocked(true);
    await waitView(v, (x) => x.state === "unlocked", "unlocked again");
  });

  it("D65B-3: the desktop app doesn't confirm the Lock: locked here, says so, and stays locked across a reconnect", async () => {
    d.lockFails = true;
    try {
      const popup = await v.openPopup();
      await popup.getByTestId("lock").click();
      await v.waitForWiped();
      assert.equal(d.unlocked, true, "the desktop app is still unlocked");
      assert.equal((await view(v)).lockReason, "user_desktop_not_locked");
      await popup.getByTestId("paired-lock-reason").getByText(/couldn't be locked/).waitFor({ timeout: 10_000 });
      await popup.close();
      // A worker restart re-authenticates with an unlocked daemon: still locked.
      await v.restart();
      await waitView(v, (x) => x.desktopLink === "authenticated", "authenticated again");
      await new Promise((r) => setTimeout(r, 500));
      const x = await view(v);
      assert.equal(x.state, "locked");
      assert.equal(x.lockReason, "user_desktop_not_locked");
      // The owner's "Unlock in the desktop app" releases it.
      const p2 = await v.openPopup();
      await p2.getByTestId("unlock-desktop").click();
      await waitView(v, (y) => y.state === "unlocked", "unlocked on the owner's request");
      await p2.close();
    } finally {
      d.lockFails = false;
    }
  });

  it("passkey sign-in paired: the bubble → 'Confirm in the desktop app' → the daemon's answer; uv on the wire, no MP", async () => {
    let release: (() => void) | null = null;
    d.answers["passkey_get"] = () =>
      new Promise((res) => {
        release = () => res({ result: ASSERTION });
      });
    const page = await v.context.newPage();
    await page.goto(v.sites.url("https", "login.example.test", "/pk"));
    await page.waitForFunction(() => (window as unknown as { signIn?: unknown }).signIn !== undefined);
    await page.evaluate(() => {
      const w = window as unknown as { signIn(): Promise<string>; r?: Promise<string> };
      w.r = w.signIn();
    });
    let b: import("playwright-core").Frame | undefined;
    for (let i = 0; i < 150 && !b; i++) {
      const f = page.frames().find((x) => x.url().includes("/passkey-bubble.html"));
      if (f && (await f.locator('[data-testid="pkb"][data-state="ready"]').count().catch(() => 0)) > 0) b = f;
      else await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(b, "the bubble shows the daemon's account");
    assert.match((await b.getByTestId("pkb").textContent()) ?? "", /paired@example\.test/);
    assert.equal(await b.getByTestId("pkb-verify").count(), 0, "paired: no Verify, no MP anywhere in the extension");
    assert.equal(await b.locator('input[type="password"]').count(), 0);
    // Board 14 E-InPage "Use passkey?" (paired): lead decision 13's caption, verbatim.
    assert.equal((await b.locator(".pkb-title").textContent())?.trim(), "Sign in with a passkey?");
    assert.equal((await b.getByTestId("pkb-confirm").textContent())?.trim(), "Verify");
    assert.equal(
      await b.getByTestId("pkb-caption").textContent(),
      "Opens the Password Vault prompt for your PIN (or master password). A click here alone never signs you in.",
    );
    await siteTheme(page, "light");
    await b.locator('[data-testid="pkb"][data-armed="true"]').waitFor({ state: "attached", timeout: 10_000 });
    await shot(page, "passkey-get-paired-light");
    await b.getByTestId("pkb-confirm").click();
    await b.getByTestId("pkb-desktop").getByText("Confirm in the desktop app (PIN or master password).").waitFor({ timeout: 10_000 });
    await d.waitFor(() => release !== null, 10_000, "passkey_get");
    const req = d.log.filter((l) => l.msg["type"] === "passkey_get").at(-1)!.msg;
    assert.equal(req["uv"], true, "the extension asks the desktop app to verify this use (C2)");
    assert.ok(!("mp" in req));
    assert.equal(req["credential_id"], CRED);
    const pending = await page.evaluate(() => Promise.race([(window as unknown as { r: Promise<string> }).r, new Promise((r) => setTimeout(() => r("pending"), 300))]));
    assert.equal(pending, "pending", "waits for the desktop app's prompt");
    release!();
    assert.equal(await page.evaluate(() => (window as unknown as { r: Promise<string> }).r), `credential:${CRED}`);
    await page.waitForFunction(() => document.querySelector("[data-pvault-passkey-bubble]") === null, undefined, { timeout: 10_000 });
    // The desktop prompt refused: the bubble says so and the request stays open; Cancel ends it.
    d.answers["passkey_get"] = () => ({ error: "reauth_required" });
    await page.evaluate(() => {
      const w = window as unknown as { signIn(): Promise<string>; r?: Promise<string> };
      w.r = w.signIn();
    });
    let b2: import("playwright-core").Frame | undefined;
    for (let i = 0; i < 150 && !b2; i++) {
      const f = page.frames().find((x) => x.url().includes("/passkey-bubble.html"));
      if (f && (await f.locator('[data-testid="pkb"][data-state="ready"]').count().catch(() => 0)) > 0) b2 = f;
      else await new Promise((r) => setTimeout(r, 100));
    }
    assert.ok(b2);
    await b2.locator('[data-testid="pkb"][data-armed="true"]').waitFor({ state: "attached", timeout: 10_000 });
    await b2.getByTestId("pkb-confirm").click();
    await b2.getByTestId("pkb-error").getByText(/Not confirmed in the desktop app/).waitFor({ timeout: 10_000 });
    await b2.getByTestId("pkb-cancel").click();
    assert.equal(await page.evaluate(() => (window as unknown as { r: Promise<string> }).r), "error:NotAllowedError");
    await page.close();
  });

  it("the desktop app stops: welcome {daemon_key: null} → 'start the desktop app', no hang; it comes back", async () => {
    d.running = false;
    const downBefore = d.helloWhileDown;
    await v.restart();
    const x = await waitView(v, (y) => y.desktopLink === "not_running", "not_running after the daemon-less welcome");
    assert.equal(x.state, "locked");
    assert.equal(d.helloWhileDown, downBefore + 1);
    const popup = await v.openPopup();
    await popup.getByTestId("paired-status").getByText(/start the desktop app/).waitFor({ timeout: 10_000 });
    // Design v3 "Desktop app not reachable" (lead decision 14: names pvault-daemon.service).
    const problem = popup.getByTestId("problem");
    assert.equal(await problem.getAttribute("data-problem"), "desktop");
    assert.equal(await problem.textContent(), "Desktop app isn't answering");
    await popup.getByText(/systemctl --user start pvault-daemon\.service/).waitFor({ timeout: 5_000 });
    assert.equal(await popup.getByTestId("status-chip").textContent(), "No session");
    await shot(popup, "11-desktop-not-reachable");
    // Asking again while it is still down: the popup says why at once (no 8 s "not answering").
    await popup.getByTestId("unlock-desktop").click();
    await popup.getByText(/Start the desktop app/).waitFor({ timeout: 10_000 });
    assert.equal(d.helloWhileDown, downBefore + 2, "retried on the owner's click");
    d.running = true;
    const asked = d.unlockRequests;
    await popup.getByTestId("unlock-desktop").click();
    await d.waitFor(() => d.unlockRequests === asked + 1, 10_000, "unlock_request after the daemon came back");
    await waitView(v, (y) => y.state === "unlocked" && y.desktopLink === "authenticated", "authenticated again");
    await popup.close();
  });

  it("a daemon signature by another key: alert, locked, and nothing sent after auth_begin", async () => {
    d.tamper = true;
    await v.restart();
    const x = await waitView(v, (y) => y.alert === "daemon_key_mismatch", "mismatch alert");
    assert.equal(x.state, "locked");
    assert.equal(x.desktopLink, "refused");
    const n = Math.max(...d.log.map((l) => l.n));
    assert.deepEqual(
      d.log.filter((l) => l.n === n).map((l) => l.msg["type"]),
      ["hello", "auth_begin"],
    );
    const popup = await v.openPopup();
    await popup.locator(".c-ban.dng").getByText(/identity didn't match/).waitFor({ timeout: 10_000 });
    await popup.getByRole("button", { name: "Dismiss" }).click();
    await popup.close();
    // The real daemon again: "Unlock in the desktop app" retries explicitly and authenticates.
    d.tamper = false;
    const p2 = await v.openPopup();
    await p2.getByTestId("unlock-desktop").click();
    await waitView(v, (y) => y.state === "unlocked", "unlocked after the real daemon answered");
    await p2.close();
  });

  it("D65B-2: `not_paired` before authentication forgets nothing; Pair again warns about a new desktop-app key", async () => {
    const pinned = (await localStorageOf(v))["pv_pairing"];
    d.rotateKey(); // the desktop app was reset: new identity, no pairings
    await v.restart();
    const x = await waitView(v, (y) => y.desktopLink === "not_recognised", "not recognised");
    assert.equal(x.state, "locked");
    assert.equal(x.mode, "paired");
    assert.deepEqual((await localStorageOf(v))["pv_pairing"], pinned, "nothing forgotten");
    const popup = await v.openPopup();
    await popup.getByTestId("not-recognised").getByText("The desktop app doesn't know this browser any more. Pair again?").waitFor({ timeout: 10_000 });
    const opened = v.context.waitForEvent("page", { timeout: 15_000 });
    await popup.getByTestId("pair-again-desktop").click();
    const setup = await opened;
    await setup.waitForLoadState();
    const { code } = await startPairing(v, d, setup);
    assert.equal(d.typeCode(code), "paired");
    await typeCode2(setup, d);
    await setup.getByTestId("pair-key-changed").waitFor({ state: "visible", timeout: 15_000 });
    assert.deepEqual((await localStorageOf(v))["pv_pairing"], pinned, "nothing pinned before the owner accepts");
    await setup.getByTestId("pair-key-accept").click();
    await setup.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
    await setup.close();
    const y = await waitView(v, (z) => z.state === "unlocked" && z.desktopLink === "authenticated", "unlocked with the new key");
    assert.equal(y.mode, "paired");
    const now = (await localStorageOf(v))["pv_pairing"] as Record<string, string>;
    assert.equal(now["daemonKey"], d.daemonKey.toString("base64url"));
  });

  it("pairing_removed (D65C-2: no daemon proof): locked, nothing forgotten until the owner chooses Forget; then first run", async () => {
    const pinned = (await localStorageOf(v))["pv_pairing"];
    d.removeAll();
    const x0 = await waitView(v, (y) => y.desktopLink === "not_recognised", "not recognised after pairing_removed");
    assert.equal(x0.state, "locked");
    assert.equal(x0.mode, "paired");
    assert.deepEqual((await localStorageOf(v))["pv_pairing"], pinned, "nothing forgotten on the host's word");
    const popup = await v.openPopup();
    await popup.getByTestId("not-recognised").waitFor({ timeout: 10_000 });
    await v.sw.evaluate(async () => {
      await (globalThis as unknown as { chrome: { storage: { local: { set(o: object): Promise<void> } } } }).chrome.storage.local.set({ pv_theme: "signal" });
    });
    await popup.getByTestId("forget-pairing").click();
    const x = await waitView(v, (y) => y.state === "no_device", "first run after the owner's Forget");
    assert.equal((await localStorageOf(v))["pv_theme"], undefined, "no account left: the theme cache goes too");
    await popup.close().catch(() => undefined);
    assert.equal(x.mode, "standalone");
    assert.equal((await localStorageOf(v))["pv_pairing"], undefined);
    // Wiped (TM-R19): no offscreen document, storage.session empty.
    const end = Date.now() + 10_000;
    while ((await v.offscreenCount()) !== 0 || Object.keys(await v.sessionStorage()).length !== 0) {
      if (Date.now() > end) throw new Error("not wiped after pairing_removed");
      await new Promise((r) => setTimeout(r, 100));
    }
  });
});

describe("an enrolled standalone browser switches to the desktop app (D65)", () => {
  const d = new FakeDaemon();
  seedDaemon(d);
  let v: Vault;

  before(async () => {
    d.v2 = false; // an old desktop app at first: the setup tab shows the standalone form
    v = await startVault({ nativeDaemon: d });
  });

  after(async () => {
    await v?.close();
  });

  it("switches, keeps the standalone device, and unpairing goes back to it", async () => {
    await v.enrol();
    assert.equal((await view(v)).state, "unlocked");
    assert.equal((await view(v)).mode, "standalone");
    d.v2 = true;
    const popup = await v.openPopup();
    const opened = v.context.waitForEvent("page", { timeout: 15_000 });
    await popup.getByTestId("switch-desktop").click({ timeout: 15_000 });
    const setup = await opened;
    await setup.waitForLoadState();
    const { code } = await startPairing(v, d, setup);
    assert.equal(d.typeCode(code), "paired");
    await typeCode2(setup, d);
    await setup.getByTestId("pair-done").getByText(/device list/).waitFor({ timeout: 15_000 });
    const x = await waitView(v, (y) => y.mode === "paired" && y.state === "unlocked", "paired + unlocked");
    assert.equal(x.username, "Chromium on Linux");
    assert.ok((await localStorageOf(v))["pv_device"], "standalone device state kept");
    await setup.close();

    // Unpair: back to the standalone device, locked, MP unlock works.
    const p = await v.openPopup();
    await p.getByTestId("unpair").click();
    await p.getByText(/Also remove this browser in the desktop app/).waitFor({ timeout: 10_000 });
    await p.close();
    await v.waitForWiped();
    assert.equal((await view(v)).mode, "standalone");
    await v.unlock();
    assert.equal((await view(v)).state, "unlocked");
  });
});
