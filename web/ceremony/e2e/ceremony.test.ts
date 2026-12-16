// /ceremony end to end (api.md §4.4, §4.5, §1.10): a real pvault-server serving the built page, a
// headless Chromium with a CDP virtual authenticator, and the Android device's side driven by the
// Rust core (`enrol_begin` … `enrol_finish_handoff`) in ceremony-harness.

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { after, before, test } from "node:test";
import { type Harness, startHarness } from "./harness.js";
import { CSP, ORIGIN, RP_HOST, type Session, openSession, until } from "./support.js";

const BINARY = process.env["PVAULT_CEREMONY_HARNESS"] ?? "";
const STATIC_DIR = process.env["PVAULT_CEREMONY_DIST"] ?? "";

let h: Harness;
let exportUrl = "";
let s: Session;

before(async () => {
  h = await startHarness(BINARY, STATIC_DIR);
  s = await openSession(h.state.api_base);
});

after(async () => {
  await s?.close();
  await h?.stop();
});

/** A fresh page load of `url` (as a new Auth Tab would do). */
async function open(url: string) {
  // A fresh tab per link, as the app opens it (Session.newTab: a callback navigation can leave the
  // old tab blocked by an invisible external-protocol prompt).
  await s.newTab();
  return s.page.goto(url);
}

const callbackOf = (id: string) => `pvault-auth://ceremony-done?id=${id}`;

function idOf(handoffUrl: string): string {
  const u = new URL(handoffUrl);
  assert.equal(u.origin, ORIGIN);
  assert.equal(u.pathname, "/ceremony");
  assert.equal(u.search, "");
  const m = /^#id=([A-Za-z0-9_-]{22})$/.exec(u.hash);
  assert.ok(m, "handoff URL carries the id in the fragment");
  return m[1]!;
}

function checkClean(sinceRequest: number): void {
  assert.deepEqual(s.problems, [], "no CSP / Trusted Types violations or page errors");
  for (const r of s.requests.slice(sinceRequest)) {
    if (r.url.startsWith("pvault-auth:")) {
      assert.match(r.url, /^pvault-auth:\/\/ceremony-done\?id=[A-Za-z0-9_-]{22}$/, "only the callback leaves the origin");
      continue;
    }
    const u = new URL(r.url);
    assert.equal(u.origin, ORIGIN, `request to another origin: ${r.url}`);
    assert.equal(u.search, "", `query string on ${u.pathname}`);
    assert.equal(r.headers["cookie"], undefined, "no cookies");
    if (u.pathname.startsWith("/v1/")) {
      assert.equal(r.headers["pvault-client"], "web/0.0.0");
      if (r.method !== "GET") assert.equal(r.headers["pvault-csrf"], "1");
    }
  }
}

test("enrolment handoff completes end to end under the real CSP", async () => {
  const id = idOf(h.state.enrol.handoff_url);
  const before = s.requests.length;
  const resp = await open(h.state.enrol.handoff_url);
  assert.ok(resp);
  assert.equal(resp.status(), 200);
  const headers = resp.headers();
  assert.equal(headers["content-security-policy"], CSP);
  assert.equal(headers["cross-origin-opener-policy"], "same-origin");
  assert.equal(headers["referrer-policy"], "no-referrer");
  assert.equal(headers["cache-control"], "no-store");

  const main = s.page.locator("main");
  await main.getByRole("heading", { name: "Add a new device" }).waitFor();
  const text = await main.innerText();
  assert.match(text, new RegExp(h.state.device_name));
  assert.match(text, /Android/);
  assert.ok(text.includes(h.state.fingerprint), "device fingerprint shown as the app shows it");

  // The assets were served as immutable hashed files under /assets/.
  // Test edit (orchestrator decision, 2026-11-18, design 15.1 restyle): the page now loads its
  // self-hosted fonts from /assets/fonts/ too (CSP font-src 'self' allows no data: URI). The js+css
  // pair is still checked exactly; every other /assets/ request must be a content-hashed font, and
  // nothing else may appear under /assets/.
  const assets = s.requests.slice(before).filter((r) => new URL(r.url).pathname.startsWith("/assets/"));
  const code = assets.filter((r) => !new URL(r.url).pathname.startsWith("/assets/fonts/"));
  assert.equal(code.length, 2);
  for (const a of code) assert.match(new URL(a.url).pathname, /^\/assets\/ceremony\.[0-9a-f]{16}\.(js|css)$/);
  for (const a of assets.filter((r) => !code.includes(r))) {
    assert.match(new URL(a.url).pathname, /^\/assets\/fonts\/[A-Za-z0-9-]+\.[0-9a-f]{16}\.ttf$/);
  }

  // Nothing is posted before the user taps.
  assert.equal(s.requests.slice(before).filter((r) => r.method === "POST").length, 0);
  assert.equal((await h.command("status")).result.satisfied, false);

  const auth = await s.addAuthenticator(h.state.credentials);
  await main.getByRole("button", { name: "Use security key" }).click();
  await until(() => s.navigations.includes(callbackOf(id)), "the pvault-auth:// callback");
  await main.getByRole("button", { name: "Back to the app" }).waitFor();
  await s.removeAuthenticator(auth);

  const st = await h.command("status");
  assert.equal(st.ok, true);
  assert.equal(st.result.satisfied, true, "the server shows the ceremony satisfied");
  assert.equal(st.result.fingerprint, h.state.fingerprint);
  const fin = await h.command("finish");
  assert.deepEqual(fin, { ok: true, result: { enrolled: true } }, "enrol_finish_handoff succeeds");
  checkClean(before);
});

test("a consumed ceremony shows 'expired or already answered'", async () => {
  await open(h.state.enrol.handoff_url);
  await s.page.getByText(/expired or was already answered/).waitFor();
  checkClean(0);
});

test("unknown and malformed ids", async () => {
  const unknown = randomBytes(16).toString("base64url");
  await open(`${ORIGIN}/ceremony#id=${unknown}`);
  await s.page.getByText(/doesn't exist/).waitFor();

  const before = s.requests.length;
  for (const bad of ["", "#", "#id=abc", "#id=AAECAwQFBgcICQoLDA0ODx", `#id=${unknown}&id=${unknown}`]) {
    await open(`${ORIGIN}/ceremony${bad}`);
    await s.page.getByText(/incomplete or broken/).waitFor();
  }
  const api = s.requests.slice(before).filter((r) => new URL(r.url).pathname.startsWith("/v1/"));
  assert.equal(api.length, 0, "a malformed id is never sent");

  // The server's own 400 for a malformed path id is also handled (fetched directly).
  const r = await fetch(`${h.state.api_base}/v1/ceremonies/abc`, { headers: { "Pvault-Client": "web/0.0.0" } });
  assert.equal(r.status, 400);
  checkClean(0);
});

test("step-up returns to the app automatically", async () => {
  const c = await h.command("stepup key_add");
  assert.equal(c.ok, true, c.error);
  const id = idOf(c.result.handoff_url);
  await open(c.result.handoff_url);
  const main = s.page.locator("main");
  await main.getByRole("heading", { name: "Confirm with your security key" }).waitFor();
  assert.match(await main.innerText(), /add a security key/);
  const auth = await s.addAuthenticator(h.state.credentials);
  await main.getByRole("button", { name: "Use security key" }).click();
  await until(() => s.navigations.includes(callbackOf(id)), "the step-up callback").catch(async (e) => {
    throw new Error(`${e}; page: ${await main.innerText()}`);
  });
  await s.removeAuthenticator(auth);
  assert.equal((await h.command("status")).result.satisfied, true);
  checkClean(0);
});

test("key registration: a key the server refuses shows the reason and stays open", async () => {
  const c = await h.command("key_add");
  assert.equal(c.ok, true, c.error);
  const id = idOf(c.result.handoff_url);
  // Chromium's virtual authenticator refuses `enforceCredentialProtectionPolicy: true` (create()
  // fails with NotAllowedError; a YubiKey 5 supports credProtect). The server only requests
  // credProtect, it doesn't verify it (api.md §2), so this test relaxes that one flag in the GET
  // answer; everything else is the server's own response.
  s.override(
    (m, u) => m === "GET" && u.pathname === `/v1/ceremonies/${id}`,
    async (route) => {
      // Straight to the local server (never route.fetch(): that would go to the real host).
      const res = await fetch(`${h.state.api_base}/v1/ceremonies/${id}`, { headers: { "Pvault-Client": "web/0.0.0" } });
      const j = await res.json();
      assert.equal(j.options.extensions.enforceCredentialProtectionPolicy, true);
      j.options.extensions.enforceCredentialProtectionPolicy = false;
      const headers: Record<string, string> = {};
      res.headers.forEach((v, k) => {
        if (k !== "content-length") headers[k] = v;
      });
      await route.fulfill({ status: res.status, headers, body: JSON.stringify(j) });
    },
  );
  await open(c.result.handoff_url);
  const main = s.page.locator("main");
  await main.getByRole("heading", { name: "Register a security key" }).waitFor();
  // A fresh authenticator: the account's keys are in excludeCredentials. The virtual authenticator's
  // attestation doesn't chain to Yubico's roots, so the server refuses it (api.md §2 rule 3).
  const auth = await s.addAuthenticator([]);
  await main.getByRole("button", { name: "Use security key" }).click();
  await main
    .getByText(/isn't one of the models this server accepts/)
    .waitFor()
    .catch(async (e) => {
      throw new Error(`${e}; page: ${await main.innerText()}`);
    });
  assert.ok(await main.getByRole("button", { name: "Use security key" }).isEnabled(), "can try again");
  assert.equal(s.navigations.includes(callbackOf(id)), false, "no return to the app");
  assert.equal((await h.command("status")).result.satisfied, false);

  // The page's success view for a registration (the POST answer replaced: only a real YubiKey's
  // attestation passes). First the answer names another key than the one create() returned
  // (review P78G-1): nothing to compare, no way back to the app.
  let echo = false;
  s.override(
    (m, u) => m === "POST" && u.pathname === `/v1/ceremonies/${id}`,
    (route) => {
      const own = (route.request().postDataJSON() as { credential: { id: string } }).credential.id;
      return route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          satisfied: true,
          registered: {
            credential_id: echo ? own : "AQID",
            credential_fingerprint: "1a2b 3c4d 5e6f 7a8b",
            aaguid: "x",
            model: "YubiKey 5 Series with NFC",
          },
        }),
      });
    },
  );
  await main.getByRole("button", { name: "Use security key" }).click();
  await main.getByText(/didn't confirm the key you touched/).waitFor();
  {
    const text = await main.innerText();
    assert.match(text, /Don't confirm a key in the app/);
    assert.equal(text.includes("1a2b 3c4d 5e6f 7a8b"), false, "another key's fingerprint is not shown");
    assert.equal(await main.getByRole("button").count(), 0, "no 'Back to the app'");
  }
  // Then the answer names the page's own credential: fingerprint + model, and no return until
  // the user taps.
  echo = true;
  await open(c.result.handoff_url);
  await main.getByRole("button", { name: "Use security key" }).click();
  await main.getByText("Your security key was registered.").waitFor();
  const text = await main.innerText();
  assert.match(text, /YubiKey 5 Series with NFC/);
  assert.match(text, /1a2b 3c4d 5e6f 7a8b/);
  await new Promise((r) => setTimeout(r, 500));
  assert.equal(s.navigations.includes(callbackOf(id)), false, "a registration waits for the tap");
  await main.getByRole("button", { name: "Back to the app" }).click();
  await until(() => s.navigations.includes(callbackOf(id)), "the registration callback");
  await s.removeAuthenticator(auth);
  checkClean(0);
});

test("cancelling the security key prompt can be retried", async () => {
  const c = await h.command("stepup export");
  assert.equal(c.ok, true, c.error);
  exportUrl = c.result.handoff_url;
  await open(c.result.handoff_url);
  const main = s.page.locator("main");
  // The key can't verify the user (no PIN): Chromium rejects with NotAllowedError, as for a cancel.
  const auth = await s.addAuthenticator(h.state.credentials, { userVerified: false });
  await main.getByRole("button", { name: "Use security key" }).click();
  await main
    .getByText(/Cancelled|can't answer/)
    .waitFor({ timeout: 20_000 })
    .catch(async (e) => {
      // What the page says instead, for the test log (as the next test does).
      throw new Error(`${e}; page: ${await main.innerText()}`);
    });
  assert.ok(await main.getByRole("button", { name: "Use security key" }).isEnabled());
  await s.removeAuthenticator(auth);
  checkClean(0);
});

test("browsers without parse*OptionsFromJSON / toJSON() use the page's own conversion", async () => {
  // The ceremony left open by the previous test, answered with the native helpers removed.
  assert.ok(exportUrl);
  const id = idOf(exportUrl);
  await s.context.addInitScript(() => {
    if (typeof PublicKeyCredential === "undefined") return; // about:blank isn't a secure context
    const P = PublicKeyCredential as unknown as Record<string, unknown>;
    delete P["parseCreationOptionsFromJSON"];
    delete P["parseRequestOptionsFromJSON"];
    delete (PublicKeyCredential.prototype as unknown as Record<string, unknown>)["toJSON"];
  });
  await open(exportUrl);
  const main = s.page.locator("main");
  assert.equal(await s.page.evaluate(() => "toJSON" in PublicKeyCredential.prototype), false);
  const auth = await s.addAuthenticator(h.state.credentials);
  await main.getByRole("button", { name: "Use security key" }).click();
  await until(() => s.navigations.includes(callbackOf(id)), "the callback (manual conversion)").catch(async (e) => {
    throw new Error(`${e}; page: ${await main.innerText()}`);
  });
  await s.removeAuthenticator(auth);
  assert.equal((await h.command("status")).result.satisfied, true);
  checkClean(0);
});

test("the id leaves the address bar; a reload says the link is no longer valid", async () => {
  const unknown = randomBytes(16).toString("base64url");
  await open(`${ORIGIN}/ceremony#id=${unknown}`);
  await s.page.getByText(/doesn't exist/).waitFor();
  assert.equal(s.page.url(), `${ORIGIN}/ceremony`, "fragment dropped with history.replaceState");
  const before = s.requests.length;
  await s.page.reload();
  await s.page.getByText(/no longer valid/).waitFor();
  assert.equal(s.requests.slice(before).filter((r) => new URL(r.url).pathname.startsWith("/v1/")).length, 0);
  checkClean(0);
});

test("server text is bidi-isolated: a U+202E device name can't reorder the fingerprint row (P78G-3)", async () => {
  const id = randomBytes(16).toString("base64url");
  const name = "Pixel \u202E9 lexiP \u2066x";
  const fp = "1a2b 3c4d 5e6f 7a8b";
  s.override(
    (m, u) => m === "GET" && u.pathname === `/v1/ceremonies/${id}`,
    (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          kind: "enrol",
          device_name: name,
          platform: "android",
          fingerprint: fp,
          options: { challenge: "AAAA", rpId: RP_HOST },
          expires_at: Date.now() + 300_000,
          satisfied: false,
        }),
      }),
  );
  await open(`${ORIGIN}/ceremony#id=${id}`);
  await s.page.locator("main").getByRole("heading", { name: "Add a new device" }).waitFor();
  const rows = await s.page.evaluate(() =>
    Array.from(document.querySelectorAll(".facts dd")).map((d) => ({
      text: d.textContent,
      prev: d.previousElementSibling?.textContent,
      bidi: getComputedStyle(d).unicodeBidi,
      dir: getComputedStyle(d).direction,
    })),
  );
  assert.deepEqual(
    rows.map((r) => [r.prev, r.text]),
    [
      ["Device", name],
      ["Platform", "Android"],
      ["Device fingerprint", fp],
      ["Valid until", rows[3]?.text],
    ],
    "each value in its own row, in order, unchanged",
  );
  for (const r of rows) assert.match(r.bidi, /^(isolate|plaintext)$/, `unicode-bidi of ${r.prev}`);
  assert.equal(rows[2]?.bidi, "isolate");
  assert.equal(rows[2]?.dir, "ltr", "the fingerprint is always left to right");
  checkClean(0);
});

test("account theme: the viewer's cached value (read-only), never the URL; no database is created", async () => {
  const dbNames = async (): Promise<string[]> => s.page.evaluate(async () => (await indexedDB.databases()).map((d) => d.name ?? ""));
  const themeAttr = async (): Promise<string | null> => {
    await s.page.waitForFunction(() => document.documentElement.hasAttribute("data-theme"), undefined, { timeout: 10_000 });
    return s.page.evaluate(() => document.documentElement.getAttribute("data-theme"));
  };
  const bg = (): Promise<string> => s.page.evaluate(() => getComputedStyle(document.body).backgroundColor);
  const before = s.requests.length;

  // No viewer here: graphite, and the viewer's database is not created by this page.
  await open(`${ORIGIN}/ceremony#id=${"A".repeat(22)}`);
  assert.equal(await themeAttr(), "graphite");
  assert.equal(await bg(), "rgb(15, 17, 21)");
  assert.ok(!(await dbNames()).includes("pvault-viewer"));

  // What the viewer stores (web/viewer/src/device.ts): Signal.
  const seed = (v: unknown) =>
    s.page.evaluate(
      (x) =>
        new Promise<void>((res, rej) => {
          const r = indexedDB.open("pvault-viewer", 1);
          r.onupgradeneeded = () => r.result.createObjectStore("device");
          r.onsuccess = () => {
            const t = r.result.transaction("device", "readwrite");
            t.objectStore("device").put(x, "theme");
            t.oncomplete = () => {
              r.result.close();
              res();
            };
          };
          r.onerror = () => rej(r.error);
        }),
      v,
    );
  await seed("signal");
  await open(`${ORIGIN}/ceremony#id=${"A".repeat(22)}`);
  assert.equal(await themeAttr(), "signal");
  assert.equal(await bg(), "rgb(31, 42, 138)");
  await seed("kreatura");
  await open(`${ORIGIN}/ceremony#id=${"A".repeat(22)}`);
  assert.equal(await themeAttr(), "kreatura");
  assert.equal(await bg(), "rgb(37, 30, 45)");
  // A URL can't choose it, and junk in the cache is graphite.
  await seed("SIGNAL");
  await open(`${ORIGIN}/ceremony?theme=signal#id=${"A".repeat(22)}&theme=signal`);
  assert.equal(await themeAttr(), "graphite");
  await s.page.evaluate(() => new Promise((r) => (indexedDB.deleteDatabase("pvault-viewer").onsuccess = r)));
  assert.deepEqual(s.problems, [], "no CSP / Trusted Types violations or page errors");
  assert.ok(s.requests.slice(before).every((r) => new URL(r.url).origin === ORIGIN));
});
