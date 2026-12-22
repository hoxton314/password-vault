// The web viewer end to end: a real pvault-server (web-harness) serving the built page at the web
// origin, headless Chromium with a CDP virtual authenticator holding the harness's synthetic YubiKeys.

import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { test } from "node:test";
import type { Page } from "playwright-core";
import { enrol, hasCookie, login, open, openItem, signedIn, start, stop, submit } from "./flows.js";
import type { Harness } from "./harness.js";
import { allowedRequest, CSP, ORIGIN, type Session, until } from "./support.js";

/** The device ids this browser enrolled as, from its own `enrol/begin` bodies (synthetic test data). */
const enrolBodies: WeakMap<Session, string[]> = new WeakMap();

function watchEnrolment(s: Session): void {
  const ids: string[] = [];
  enrolBodies.set(s, ids);
  s.page.on("request", (r) => {
    if (r.method() === "POST" && r.url() === `${ORIGIN}/v1/enrol/begin`) {
      const body = JSON.parse(r.postData() ?? "{}") as { device?: { device_id?: string } };
      if (typeof body.device?.device_id === "string") ids.push(body.device.device_id);
    }
  });
}

/** Every request is same-origin, in the read-only allowlist and carries no Authorization header. */
function assertReadOnly(s: Session, ownDevices: readonly string[] = []): void {
  assert.ok(s.requests.length > 0);
  for (const r of s.requests) {
    assert.ok(allowedRequest(r.method, r.url, ownDevices), `request outside the read-only allowlist: ${r.method} ${r.url}`);
    assert.equal(r.headers["authorization"], undefined, `Authorization header on ${r.url}`);
  }
  assert.deepEqual(s.problems, []);
}

/** What this browser keeps in the viewer's database (an empty list once it was wiped). */
async function storedKeys(page: Page): Promise<string[]> {
  return page.evaluate(async () => {
    if (!(await indexedDB.databases()).some((d) => d.name === "pvault-viewer")) return [];
    const db = await new Promise<IDBDatabase>((res, rej) => {
      const r = indexedDB.open("pvault-viewer");
      r.onsuccess = () => res(r.result);
      r.onerror = () => rej(r.error);
    });
    if (!db.objectStoreNames.contains("device")) {
      db.close();
      return [];
    }
    const keys = await new Promise<string[]>((res) => {
      const r = db.transaction("device").objectStore("device").getAllKeys();
      r.onsuccess = () => res(r.result.map(String));
    });
    db.close();
    return keys;
  });
}

async function clipboard(page: Page): Promise<string> {
  return page.evaluate(() => navigator.clipboard.readText());
}

async function copyField(page: Page, id: string): Promise<void> {
  await page.evaluate(() => navigator.clipboard.writeText("-"));
  await page.locator(`.field[data-field="${id}"] .btn-copy`).click();
}

async function copied(page: Page, id: string): Promise<string> {
  await copyField(page, id);
  await until(async () => (await clipboard(page)) !== "-", `the copy of ${id}`);
  return clipboard(page);
}

function totpNow(uri: string, at: number): string {
  const u = new URL(uri);
  const secret = (u.searchParams.get("secret") ?? "").toUpperCase().replace(/=+$/, "");
  const digits = Number(u.searchParams.get("digits") ?? "6");
  const period = Number(u.searchParams.get("period") ?? "30");
  const alg = (u.searchParams.get("algorithm") ?? "SHA1").toLowerCase();
  const A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of secret) bits += A.indexOf(c).toString(2).padStart(5, "0");
  const key = Buffer.from((bits.match(/.{8}/g) ?? []).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 1000 / period)));
  const h = createHmac(alg, key).update(counter).digest();
  const o = (h[h.length - 1] ?? 0) & 0xf;
  const v = (h.readUInt32BE(o) & 0x7fffffff) % 10 ** digits;
  return String(v).padStart(digits, "0");
}

async function withHarness(f: (h: Harness, s: Session) => Promise<void>, viewport?: { width: number; height: number }): Promise<void> {
  const { h, s } = await start(viewport);
  watchEnrolment(s);
  try {
    await f(h, s);
  } finally {
    await stop(h, s);
  }
}

test("first sign-in enrols (fingerprint first), a reload signs in with the login ceremony; cookie, headers, read-only", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    const res = await s.page.goto(`${ORIGIN}/`);
    assert.ok(res);
    const hd = res.headers();
    assert.equal(res.status(), 200);
    assert.equal(hd["content-security-policy"], CSP);
    assert.equal(hd["cross-origin-opener-policy"], "same-origin");
    assert.equal(hd["x-content-type-options"], "nosniff");
    assert.equal(hd["referrer-policy"], "no-referrer");
    assert.equal(hd["cache-control"], "no-store");
    assert.match(hd["content-type"] ?? "", /^text\/html/);
    assert.equal(hd["set-cookie"], undefined);
    // The sign-in screen: the board's lead and the TM-R7 line.
    await s.page.locator("form.form").waitFor();
    const text = (await s.page.locator(".signin").textContent()) ?? "";
    assert.ok(text.includes("Your security key is asked every time here, even on a browser you've used before."));
    assert.ok(text.includes("This page runs whatever code your server sends it. The desktop app and the browser extension don't depend on that."));

    const fp = await enrol(s.page, h.state.username, h.mp);
    assert.equal(await s.page.locator("#wp").count(), 0, "the form is gone");
    assert.ok(await hasCookie(s), "Chromium stored __Host-pvault");
    const sc = s.setCookies.find((c) => c.startsWith("__Host-pvault=") && !/Max-Age=0/i.test(c)) ?? "";
    for (const attr of ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"]) assert.ok(sc.includes(attr), `cookie ${attr}`);
    const cookie = (await s.context.cookies(ORIGIN)).find((c) => c.name === "__Host-pvault");
    assert.ok(cookie?.httpOnly && cookie.secure && cookie.sameSite === "Strict");
    assert.equal(await s.page.evaluate(() => document.cookie), "", "the page can't read the cookie");
    assert.match((await s.page.locator("#status").textContent()) ?? "", /^Read-only · signs out in 15 min$/);
    // IndexedDB: the non-extractable key + the device state; nothing in localStorage.
    const stored = await s.page.evaluate(async () => {
      const db = await new Promise<IDBDatabase>((res, rej) => {
        const r = indexedDB.open("pvault-viewer");
        r.onsuccess = () => res(r.result);
        r.onerror = () => rej(r.error);
      });
      const get = (k: string) =>
        new Promise<unknown>((res) => {
          const r = db.transaction("device").objectStore("device").get(k);
          r.onsuccess = () => res(r.result);
        });
      const key = (await get("active")) as { privateKey: CryptoKey } | undefined;
      const state = (await get("state")) as { username: string; state: Uint8Array } | undefined;
      const pending = await get("pending");
      const theme = await get("theme");
      db.close();
      return {
        extractable: key?.privateKey.extractable,
        type: key?.privateKey.type,
        username: state?.username,
        stateLen: state?.state.length,
        pending: pending === undefined,
        theme,
        attr: document.documentElement.getAttribute("data-theme"),
        local: localStorage.length,
        caches: "caches" in self ? (await caches.keys()).length : 0,
        sw: (await navigator.serviceWorker?.getRegistrations())?.length ?? 0,
      };
    });
    assert.deepEqual(stored, { extractable: false, type: "private", username: h.state.username, stateLen: stored.stateLen, pending: true, theme: "graphite", attr: "graphite", local: 0, caches: 0, sw: 0 });
    // The account's theme (data-model §2.9): read-only here, and the page says where to change it.
    assert.equal(await s.page.getByTestId("theme-note").textContent(), "Theme: Graphite. Change it in the desktop or phone app.");
    assert.ok((stored.stateLen ?? 0) > 0);

    // Assets: hashed, immutable.
    const assets = s.requests.filter((r) => r.url.startsWith(`${ORIGIN}/assets/`)).map((r) => new URL(r.url).pathname);
    assert.ok(assets.some((p) => /^\/assets\/viewer\.[0-9a-f]{16}\.js$/.test(p)));
    assert.ok(assets.some((p) => /^\/assets\/pvault_wasm_bg\.[0-9a-f]{16}\.wasm$/.test(p)));
    const wasm = s.responses.find((r) => /\/assets\/pvault_wasm_bg\.[0-9a-f]{16}\.wasm$/.test(r.url));
    assert.ok(wasm);
    assert.equal(wasm.headers["content-type"], "application/wasm");
    assert.match(wasm.headers["cache-control"] ?? "", /immutable/);
    assert.equal(wasm.headers["content-security-policy"], CSP);

    // Reload: a sign-in of the enrolled browser (login ceremony, no enrolment).
    const before = s.requests.length;
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    assert.equal(await s.page.locator("#wu").inputValue(), h.state.username);
    assert.equal(await s.page.locator("#wu").getAttribute("readonly"), "");
    await login(s.page, h.mp);
    const after = s.requests.slice(before).map((r) => `${r.method} ${new URL(r.url).pathname}`);
    assert.ok(after.includes("POST /v1/auth/challenge") && after.includes("POST /v1/auth/login"), "login ceremony");
    assert.ok(!after.some((r) => r.includes("/v1/enrol/")), "no second enrolment");
    assert.equal(await s.page.locator(".fact-fp").count(), 0, "no fingerprint at a sign-in");
    assert.match(fp, /^[0-9a-f]{4}( [0-9a-f]{4}){3}$/);
    assertReadOnly(s);
  });
});

test("a wrong master password is refused at enrolment and at sign-in", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await submit(s.page, h.state.username, "not the master password");
    await s.page.locator(".msg-attention", { hasText: "Wrong username or master password." }).waitFor({ timeout: 60_000 });
    assert.equal(await s.page.locator("#wp").inputValue(), "", "the MP field is empty");
    await enrol(s.page, h.state.username, h.mp);
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    await submit(s.page, null, "still not it");
    await s.page.locator(".msg-attention", { hasText: "Wrong username or master password." }).waitFor({ timeout: 60_000 });
    await login(s.page, h.mp);
    assertReadOnly(s);
  });
});

test("a cancelled key prompt can be tried again", async () => {
  await withHarness(async (h, s) => {
    // A key without the account's credentials: the browser's prompt ends with NotAllowedError.
    const empty = await s.addAuthenticator([]);
    await open(s.page);
    await submit(s.page, h.state.username, h.mp);
    await s.page.getByRole("button", { name: "Touch your security key" }).click({ timeout: 60_000 });
    await s.page.locator(".msg-attention", { hasText: "Cancelled, or the security key wasn't touched in time." }).waitFor({ timeout: 90_000 });
    assert.equal(await s.page.locator(".fact-fp").count(), 1, "the fingerprint stays");
    await s.removeAuthenticator(empty);
    await s.addAuthenticator(h.state.credentials);
    await s.page.getByRole("button", { name: "Try again" }).click();
    await signedIn(s.page);
    assertReadOnly(s);
  });
});

test("search, the item view of every seeded type, copy, TOTP, the sensitive re-auth", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    const page = s.page;
    const titles = async () => page.locator(".row-title").allTextContents();
    assert.deepEqual(await titles(), ["App token", "Bank", "Example", "Forum", "Me", "Visa", "Wifi"], "trashed items aren't listed");
    assert.equal(await page.locator(".search-input").getAttribute("placeholder"), "Search 7 items");
    assert.equal(await page.locator(".list-head").textContent(), "7 items");
    await page.fill(".search-input", "vis");
    await until(async () => (await titles()).join() === "Visa", "the search");
    assert.equal(await page.locator(".list-head").textContent(), "1 result for “vis”");
    await page.fill(".search-input", "example.test");
    await until(async () => (await titles()).join() === "Bank,Example,Forum", "the host search");
    await page.fill(".search-input", "zzz");
    await until(async () => (await titles()).length === 0, "no result");
    assert.equal(await page.locator(".list-head").textContent(), "0 results for “zzz”");
    await page.fill(".search-input", "");

    // Login with TOTP.
    await openItem(page, "Example");
    const labels = await page.locator(".field-label").allTextContents();
    assert.deepEqual(labels, ["Username", "Password", "One-time code", "Notes", "Website"]);
    assert.equal(await page.locator('.field[data-field="username"] .field-value').textContent(), "alice");
    assert.equal(await page.locator('.field[data-field="password"] .field-value').textContent(), "••••••••••••••");
    assert.equal(await page.locator('.field[data-field="url"] .field-value').textContent(), "https://example.test/login");
    assert.equal(await page.locator(".item-sub").textContent(), "example.test");
    const code = ((await page.locator(".field-otp").textContent()) ?? "").replace(" ", "");
    const uri = (h.state as unknown as { totp_uri: string }).totp_uri;
    const now = Date.now();
    assert.ok([totpNow(uri, now), totpNow(uri, now - 30_000)].includes(code), "the live TOTP code");
    assert.match((await page.locator(".otp-left").textContent()) ?? "", /^\d{1,2} s$/);
    assert.equal(await copied(page, "password"), "synthetic-pw-1");
    const otp = await copied(page, "otp");
    assert.ok([totpNow(uri, Date.now()), totpNow(uri, Date.now() - 30_000)].includes(otp));
    assert.equal(await copied(page, "notes"), "synthetic login notes");
    assert.equal(await copied(page, "url"), "https://example.test/login");
    assert.equal(await copied(page, "username"), "alice");
    await page.locator(".manage", { hasText: "The web viewer is read-only. Manage in the desktop app to edit, rotate or delete." }).waitFor();

    // Custom field (concealed).
    await openItem(page, "Forum");
    const cf = (h.state.items["login_custom_field"] as unknown as { custom_field: { id: string } }).custom_field.id;
    assert.equal(await page.locator(`.field[data-field="${cf}"] .field-label`).textContent(), "Security answer");
    assert.equal(await copied(page, cf), "synthetic-answer");

    // Secure note, card, identity, keyring secret.
    await openItem(page, "Wifi");
    assert.equal(await copied(page, "body"), "synthetic note body\nsecond line");
    await openItem(page, "Visa");
    assert.equal(await page.locator('.field[data-field="cardholder"] .field-value').textContent(), "I. Synthetic");
    assert.equal(await page.locator('.field[data-field="exp_month"] .field-value').textContent(), "12");
    assert.equal(await copied(page, "number"), "4111 1111 1111 1111");
    assert.equal(await copied(page, "cvv"), "123");
    assert.equal(await copied(page, "pin"), "9876");
    await openItem(page, "Me");
    assert.equal(await page.locator('.field[data-field="display_name"] .field-value').textContent(), "Alice Example");
    assert.equal(await copied(page, "email"), "alice@example.test");
    assert.equal(await copied(page, "phone"), "+48 000 000 000");
    assert.equal(await copied(page, "city"), "Testville");
    await openItem(page, "App token");
    assert.equal(await page.locator('.field[data-field="attr:service"] .field-value').textContent(), "synthetic-app");
    assert.equal(await copied(page, "secret"), "synthetic-keyring-secret");

    // No hidden value ever reaches the DOM.
    const dom = (await page.content()) + ((await page.locator("body").textContent()) ?? "");
    for (const secret of ["synthetic-pw-1", "synthetic-sensitive-pw", "synthetic-answer", "4111 1111", "synthetic-keyring-secret", "synthetic note body", "9876", h.mp]) {
      assert.ok(!dom.includes(secret), `a secret in the DOM: ${secret.slice(0, 6)}…`);
    }

    // Sensitive item (D24): Copy asks for the master password again.
    await openItem(page, "Bank");
    await page.evaluate(() => navigator.clipboard.writeText("-"));
    await page.locator('.field[data-field="password"] .btn-copy').click();
    const mpField = page.locator('.field[data-field="password"] .reauth input[type=password]');
    await mpField.fill("wrong");
    await page.locator('.field[data-field="password"] .reauth button[type=submit]').click();
    await page.locator('.field[data-field="password"] .msg-attention', { hasText: "Wrong master password." }).waitFor({ timeout: 30_000 });
    assert.equal(await clipboard(page), "-");
    await page.locator('.field[data-field="password"] .btn-copy').click();
    await mpField.fill(h.mp);
    await page.locator('.field[data-field="password"] .reauth button[type=submit]').click();
    await until(async () => (await clipboard(page)) === "synthetic-sensitive-pw", "the sensitive copy", 30_000);
    // One grant, one use: the next copy asks again.
    await page.locator('.field[data-field="notes"] .btn-copy').click();
    await page.locator('.field[data-field="notes"] .reauth input[type=password]').waitFor();
    assertReadOnly(s);
  });
});

test("the Codes page: TOTP codes only, search, countdown, copy; no passkeys on a login without them", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    const page = s.page;
    // An item without passkeys shows no passkey section (read only, AP-D4).
    await openItem(page, "Example");
    assert.equal(await page.locator(".passkeys").count(), 0);
    await page.locator('[data-testid="tab-codes"]').click();
    await page.locator(".codes").waitFor();
    assert.deepEqual(await page.locator(".code-row .row-title").allTextContents(), ["Example"], "only the TOTP login");
    assert.equal(await page.locator(".codes .list-head").textContent(), "1 code");
    const uri = (h.state as unknown as { totp_uri: string }).totp_uri;
    const shown = ((await page.locator(".code-value").textContent()) ?? "").replace(" ", "");
    const now = Date.now();
    assert.ok([totpNow(uri, now), totpNow(uri, now - 30_000)].includes(shown), "the live code");
    const left = async (): Promise<number> => Number(((await page.locator(".code-row .otp-left").textContent()) ?? "").replace(" s", ""));
    const first = await left();
    assert.ok(first >= 1 && first <= 30);
    await until(async () => (await left()) !== first, "the countdown");
    await page.evaluate(() => navigator.clipboard.writeText("-"));
    await page.locator(".code-row .btn-copy").click();
    await until(async () => (await clipboard(page)) !== "-", "the code's copy");
    const c = await clipboard(page);
    assert.ok([totpNow(uri, Date.now()), totpNow(uri, Date.now() - 30_000)].includes(c));
    assert.match((await page.locator(".code-row .msg").textContent()) ?? "", /^Copied\. The clipboard is cleared after \d{1,2} seconds?, when this page has focus\.$/);
    await page.fill(".search-input", "zzz");
    await until(async () => (await page.locator(".code-row").count()) === 0, "the search");
    assert.equal(await page.locator(".codes .list-head").textContent(), "0 results for “zzz”");
    await page.fill(".search-input", "exa");
    await until(async () => (await page.locator(".code-row").count()) === 1, "the search again");
    // Back to the items: the list is there as before.
    await page.locator('[data-testid="tab-items"]').click();
    await page.locator(".list .row-title", { hasText: "Visa" }).waitFor();
    assertReadOnly(s);
  });
});

test("a login's passkeys: listed read only, with the owner's name, the account and the dates", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    const page = s.page;
    const seeded = (h.state.items["login_custom_field"] as unknown as { passkeys: Array<{ credential_id: string }> }).passkeys;
    assert.equal(seeded.length, 2);
    await openItem(page, "Forum");
    const sec = page.locator(".passkeys");
    await sec.waitFor();
    assert.equal(await sec.locator(".section-title").textContent(), "2 passkeys");
    const row = (i: number) => sec.locator(`.passkey[data-passkey="${seeded[i]!.credential_id}"]`);
    const today = new Date().toISOString().slice(0, 10);
    // Renamed by the owner, with a sign-in recorded.
    assert.equal(await row(0).locator(".row-title").textContent(), "Work laptop");
    assert.equal(await row(0).locator(".row-sub").first().textContent(), "example.test · alice");
    assert.match((await row(0).locator(".passkey-dates").textContent()) ?? "", /^Created \d{4}-\d{2}-\d{2} · Last used \d{4}-\d{2}-\d{2}$/);
    // As the site made it.
    assert.equal(await row(1).locator(".row-title").textContent(), "alice-admin");
    assert.equal(await row(1).locator(".row-sub").first().textContent(), "example.test");
    const plain = (await row(1).locator(".passkey-dates").textContent()) ?? "";
    assert.match(plain, /^Created \d{4}-\d{2}-\d{2} · No sign-in recorded$/);
    assert.ok(plain.slice(8, 18) <= today);
    // Nothing to press (TM-R65).
    assert.equal(await sec.locator("button, input, a").count(), 0);
    assert.equal(await sec.locator(".hint").textContent(), "Rename or delete passkeys in the desktop app.");
    assertReadOnly(s);
  });
});

test("the clipboard is cleared after 30 s", async () => {
  await withHarness(async (h, s) => {
    await s.context.clock.install();
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    await openItem(s.page, "Example");
    assert.equal(await copied(s.page, "password"), "synthetic-pw-1");
    await s.context.clock.fastForward(20_000);
    assert.equal(await clipboard(s.page), "synthetic-pw-1");
    await s.context.clock.fastForward(11_000);
    await until(async () => (await clipboard(s.page)) === "", "the clipboard clear");
    // Something else in the clipboard by then is left alone.
    assert.equal(await copied(s.page, "username"), "alice");
    await s.page.evaluate(() => navigator.clipboard.writeText("mine"));
    await s.context.clock.fastForward(31_000);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(await clipboard(s.page), "mine");

    // No focus when the 30 s are up: the copy stays recorded and the next focus clears it (review V1).
    assert.equal(await copied(s.page, "password"), "synthetic-pw-1");
    await s.page.evaluate(() => Object.defineProperty(document, "hasFocus", { value: () => false, configurable: true }));
    await s.context.clock.fastForward(31_000);
    await new Promise((r) => setTimeout(r, 300));
    assert.equal(await clipboard(s.page), "synthetic-pw-1", "no focus: not cleared yet");
    await s.page.evaluate(() => {
      delete (document as unknown as { hasFocus?: unknown }).hasFocus;
      window.dispatchEvent(new Event("focus"));
    });
    await until(async () => (await clipboard(s.page)) === "", "the clear when focus comes back");

    // Sign out clears a fresh copy at once.
    assert.equal(await copied(s.page, "password"), "synthetic-pw-1");
    await s.page.getByRole("button", { name: "Sign out" }).click();
    await s.page.locator("form.form").waitFor();
    assert.equal(await clipboard(s.page), "");
  });
});

test("leaving the page locks (session/end); a back/forward cache restore reloads", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    const before = s.requests.length;
    await s.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pagehide", { persisted: true })));
    await until(
      async () => s.requests.slice(before).some((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/session/end`),
      "session/end at pagehide",
    );
    await until(async () => !(await hasCookie(s)), "the cookie expired");
    // The page stayed (a synthetic event): the timers are stopped and the session is gone.
    assert.equal(await s.page.locator(".viewer").count(), 1);
    await s.page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
    await s.page.locator("form.form").waitFor({ timeout: 30_000 });
    await login(s.page, h.mp);
    assertReadOnly(s);
  });
});

test("Forget while a sync is running: the sync saves nothing, the database stays deleted", async () => {
  await withHarness(async (h, s) => {
    await s.context.clock.install();
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    let held = 0;
    s.override(
      (m, u) => m === "GET" && u.pathname === "/v1/sync",
      async (route, forward) => {
        held += 1;
        await new Promise((r) => setTimeout(r, 1500));
        const a = await forward();
        await route.fulfill({ status: a.status, headers: a.headers, body: a.body });
      },
    );
    // The 5-minute sync starts and is held; Forget is confirmed meanwhile.
    await s.context.clock.fastForward("05:01");
    await until(async () => held > 0, "the held sync");
    await s.page.getByRole("button", { name: "Forget this browser" }).click();
    await s.page.locator(".confirm .btn-danger").click();
    await s.page.locator(".msg-safe", { hasText: "This browser was forgotten." }).waitFor({ timeout: 30_000 });
    assert.deepEqual(await storedKeys(s.page), []);
    await new Promise((r) => setTimeout(r, 1000));
    assert.deepEqual(await storedKeys(s.page), [], "nothing recreated it");
  });
});

test("idle lock after 15 minutes: lock, reload, the expired banner, cookie gone", async () => {
  await withHarness(async (h, s) => {
    await s.context.clock.install();
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    await s.context.clock.fastForward("05:00");
    await until(async () => (await s.page.locator("#status").textContent()) === "Read-only · signs out in 10 min", "the countdown");
    // Activity resets the count.
    await s.page.locator(".search-input").click();
    await s.context.clock.fastForward("00:02");
    await until(async () => (await s.page.locator("#status").textContent()) === "Read-only · signs out in 15 min", "the reset");
    const lockSeen = s.requests.length;
    await s.context.clock.fastForward("15:01");
    await s.page.locator(".msg-attention", { hasText: "Signed out after 15 minutes without activity." }).waitFor({ timeout: 30_000 });
    assert.ok(
      s.requests.slice(lockSeen).some((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/session/end`),
      "session/end (lock)",
    );
    assert.equal(await s.page.locator("#status").isHidden(), true);
    await until(async () => !(await hasCookie(s)), "the cookie expired");
    // The banner is shown once.
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    assert.equal(await s.page.locator(".msg-attention").count(), 0);
    assertReadOnly(s);
  });
});

test("the 12-hour end of a web session", async () => {
  await withHarness(async (h, s) => {
    await s.context.clock.install();
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    await s.context.clock.fastForward("12:00:01");
    await s.page.locator(".msg-attention", { hasText: "Your 12-hour web session ended." }).waitFor({ timeout: 30_000 });
  });
});

test("a 401 from the server ends the session", async () => {
  await withHarness(async (h, s) => {
    await s.context.clock.install();
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    s.override(
      (m, u) => m === "GET" && u.pathname === "/v1/sync",
      (route) =>
        route.fulfill({
          status: 401,
          contentType: "application/json",
          body: JSON.stringify({ error: { code: "session_ended", message: "session ended", details: { reason: "revoked" } } }),
        }),
    );
    // The 5-minute sync (and the token refresh) meet the dead session.
    await s.context.clock.fastForward("05:01");
    await s.page.locator(".msg-attention", { hasText: "Your session ended." }).waitFor({ timeout: 30_000 });
  });
});

test("a pending recovery shows the warning banner", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    // `account.recovery` is server state shown to every client (§5.2); not part of the signed chain.
    s.override(
      (m, u) => m === "GET" && u.pathname === "/v1/sync",
      async (route, forward) => {
        const a = await forward();
        if (a.status !== 200) return route.fulfill({ status: a.status, headers: a.headers, body: a.body });
        const j = JSON.parse(a.body.toString("utf8")) as { account?: Record<string, unknown> };
        if (j.account) {
          const now = Date.now();
          j.account["recovery"] = {
            recovery_id: "AAAAAAAAAAAAAAAAAAAAAA",
            state: "pending",
            started_at: now,
            not_before: now + 86_400_000,
            claim_until: now + 4 * 86_400_000,
            node_name: "elsewhere",
            device_name: "Unknown",
            platform: "linux",
          };
        }
        await route.fulfill({ status: 200, headers: a.headers, body: JSON.stringify(j) });
      },
    );
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    const banner = s.page.locator(".banner");
    await banner.waitFor({ timeout: 30_000 });
    assert.equal(
      await banner.locator(".msg-text").textContent(),
      "A recovery of this account is pending. If you didn't start it, cancel it in the desktop app.",
    );
    assert.equal(await s.page.getByRole("button", { name: /cancel/i }).count(), 0, "no cancel action (deferred)");
  });
});

test("storage cleared: the browser enrols again; a replaced key: set this browser up again", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    const fp1 = await enrol(s.page, h.state.username, h.mp);
    // The site's data cleared (IndexedDB gone): a new device.
    await s.page.evaluate(
      () =>
        new Promise<void>((res) => {
          const r = indexedDB.deleteDatabase("pvault-viewer");
          r.onsuccess = () => res();
          r.onblocked = () => res();
        }),
    );
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    assert.equal(await s.page.locator("#wu").inputValue(), "");
    const fp2 = await enrol(s.page, h.state.username, h.mp);
    assert.notEqual(fp1, fp2);

    // Another key in place of the registered one: the sign-in says to set this browser up again.
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    await s.page.evaluate(async () => {
      const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"])) as CryptoKeyPair;
      const pub = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      const db = await new Promise<IDBDatabase>((res) => {
        const r = indexedDB.open("pvault-viewer");
        r.onsuccess = () => res(r.result);
      });
      await new Promise<void>((res) => {
        const r = db.transaction("device", "readwrite").objectStore("device").put({ alg: 2, privateKey: pair.privateKey, publicKey: pub }, "active");
        r.onsuccess = () => res();
      });
      db.close();
    });
    await s.page.reload();
    await s.page.locator("form.form").waitFor();
    await submit(s.page, null, h.mp);
    await s.page.locator(".msg-attention", { hasText: "Set up this browser again: enter your master password and touch your key." }).waitFor({ timeout: 60_000 });
    assert.equal(await s.page.locator("#wp").inputValue(), "");
    const fp3 = await enrol(s.page, null, h.mp);
    assert.notEqual(fp3, fp2);
    const ids = enrolBodies.get(s) ?? [];
    assert.equal(ids.length, 3);
    assertReadOnly(s);
  });
});

test("Sign out ends the session; the browser stays enrolled", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    await s.page.getByRole("button", { name: "Sign out" }).click();
    await s.page.locator("form.form").waitFor();
    assert.ok(s.requests.some((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/session/end`));
    await until(async () => !(await hasCookie(s)), "the cookie expired");
    assert.equal(await s.page.locator("#wu").inputValue(), h.state.username);
    await login(s.page, h.mp);
    assertReadOnly(s);
  });
});

test("Forget this browser: confirm, self-revoke, local wipe; offline: wiped anyway", async () => {
  await withHarness(async (h, s) => {
    await s.addAuthenticator(h.state.credentials);
    await open(s.page);
    await enrol(s.page, h.state.username, h.mp);
    await s.page.getByRole("button", { name: "Forget this browser" }).click();
    await s.page.locator(".confirm", { hasText: "This browser will need to be set up again (master password + security key)" }).waitFor();
    await s.page.getByRole("button", { name: "Cancel" }).click();
    assert.equal(await s.page.locator(".confirm").count(), 0);
    // A second tab of the viewer (on the sign-in screen, holding the database open) lets go of it
    // and reloads, so the wipe isn't blocked (review M1).
    const other = await s.context.newPage();
    await other.goto(`${ORIGIN}/`);
    await other.locator("form.form").waitFor();
    await s.page.getByRole("button", { name: "Forget this browser" }).click();
    await s.page.locator(".confirm .btn-danger").click();
    await s.page.locator(".msg-safe", { hasText: "This browser was forgotten." }).waitFor({ timeout: 30_000 });
    await other.locator(".msg-safe", { hasText: "This browser was forgotten." }).waitFor({ timeout: 30_000 });
    await other.close();
    const own = enrolBodies.get(s) ?? [];
    assert.equal(own.length, 1);
    assert.ok(s.requests.some((r) => r.method === "POST" && r.url === `${ORIGIN}/v1/devices/${own[0]}/revoke`), "self-revoke");
    assert.deepEqual(await storedKeys(s.page), [], "the key and the state are deleted");
    assert.equal(await s.page.locator("#wu").inputValue(), "");
    // The revoke ended the device's sessions on the server; the dead cookie may stay in the jar
    // until the browser drops it (only session/end and a 401 expire it, §4.7), and is ignored by the
    // next sign-in.
    assertReadOnly(s, own);

    // The revoked device can't come back: a new enrolment, then forget it with the server unreachable.
    await enrol(s.page, h.state.username, h.mp);
    s.override(
      (m, u) => m === "POST" && /^\/v1\/devices\/[^/]+\/revoke$/.test(u.pathname),
      (route) => route.abort("internetdisconnected"),
    );
    await s.page.getByRole("button", { name: "Forget this browser" }).click();
    await s.page.locator(".confirm .btn-danger").click();
    await s.page
      .locator(".msg-attention", { hasText: "The old device stays in the desktop app's device list until you revoke it there." })
      .waitFor({ timeout: 60_000 });
    assert.deepEqual(await storedKeys(s.page), []);
    assertReadOnly(s, enrolBodies.get(s) ?? []);
  });
});

test("narrow (390): list → item → ← Results", async () => {
  await withHarness(
    async (h, s) => {
      await s.addAuthenticator(h.state.credentials);
      await open(s.page);
      await enrol(s.page, h.state.username, h.mp);
      assert.ok(await s.page.locator(".list").isVisible());
      assert.ok(await s.page.locator(".detail").isHidden());
      assert.ok(await s.page.locator(".back").isHidden());
      await openItem(s.page, "Example");
      assert.ok(await s.page.locator(".list").isHidden());
      assert.ok(await s.page.locator(".back").isVisible());
      await s.page.getByRole("button", { name: "← Results" }).click();
      assert.ok(await s.page.locator(".list").isVisible());
      assert.ok(await s.page.locator(".detail").isHidden());
      const overflow = await s.page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
      assert.equal(overflow, false, "no horizontal overflow");
    },
    { width: 390, height: 844 },
  );
});

