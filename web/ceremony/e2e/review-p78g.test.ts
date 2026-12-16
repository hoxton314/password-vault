// Review P78G (docs/spec/review/ceremony-page.md): the proofs of P78G-1 and P78G-2, which run with
// the rest of the e2e since the fixes (P78G_RUN no longer matters).

import assert from "node:assert/strict";
import { after, before, test } from "node:test";
import { type Harness, startHarness } from "./harness.js";
import { type Session, openSession } from "./support.js";

const BINARY = process.env["PVAULT_CEREMONY_HARNESS"] ?? "";
const STATIC_DIR = process.env["PVAULT_CEREMONY_DIST"] ?? "";

let h: Harness;
let s: Session;

before(async () => {
  h = await startHarness(BINARY, STATIC_DIR);
  s = await openSession(h.state.api_base);
  // Enrol the harness's Android device through the page first (key_add needs its session).
  await open(h.state.enrol.handoff_url);
  const auth = await s.addAuthenticator(h.state.credentials);
  await s.page.locator("main").getByRole("button", { name: "Use security key" }).click();
  await s.page.locator("main").getByRole("button", { name: "Back to the app" }).waitFor();
  await s.removeAuthenticator(auth);
  assert.deepEqual(await h.command("finish"), { ok: true, result: { enrolled: true } });
});

after(async () => {
  await s?.close();
  await h?.stop();
});

async function open(url: string) {
  await s.freshTabAfterCallback();
  await s.page.goto("about:blank");
  return s.page.goto(url);
}

/** The server's real GET answer for `id`, passed through `edit`. */
function overrideGet(id: string, edit: (j: any) => void): void {
  s.override(
    (m, u) => m === "GET" && u.pathname === `/v1/ceremonies/${id}`,
    async (route) => {
      const res = await fetch(`${h.state.api_base}/v1/ceremonies/${id}`, { headers: { "Pvault-Client": "web/0.0.0" } });
      const j = await res.json();
      edit(j);
      const headers: Record<string, string> = {};
      res.headers.forEach((v, k) => {
        if (k !== "content-length") headers[k] = v;
      });
      await route.fulfill({ status: res.status, headers, body: JSON.stringify(j) });
    },
  );
}

/** A `key_add` registration ceremony, after its `key_add` step-up answered through the page. */
async function keyAdd(): Promise<{ id: string; url: string }> {
  const st = await h.command("stepup key_add");
  assert.equal(st.ok, true, st.error);
  await open(st.result.handoff_url);
  const auth = await s.addAuthenticator(h.state.credentials);
  await s.page.locator("main").getByRole("button", { name: "Use security key" }).click();
  await s.page.locator("main").getByText(/Returning to the app/).waitFor();
  await s.removeAuthenticator(auth);
  const c = await h.command("key_add");
  assert.equal(c.ok, true, c.error);
  return { id: new URL(c.result.handoff_url).hash.slice(4), url: c.result.handoff_url };
}

const STRANGER = { credential_id: "c3RyYW5nZXI", credential_fingerprint: "dead beef 0bad f00d", aaguid: "x", model: "YubiKey 5 NFC" };

test(
  "P78G-1: a registration already satisfied when the page loads must not present the answering key as the one to confirm",
  async () => {
    const { id, url } = await keyAdd();
    // TM-R53: someone past the gate who learned the id answered first with their own key. The GET
    // answer is the server's real one, with the state the server reports for that case.
    overrideGet(id, (j) => {
      j.satisfied = true;
      j.registered = STRANGER;
    });
    await open(url);
    const main = s.page.locator("main");
    await main.getByRole("heading", { name: "Register a security key" }).waitFor();
    const text = await main.innerText();
    // Before the fix: "This request was already answered." + the stranger's fingerprint and model +
    // "Back to the app"; the app then showed the same two values and they "matched".
    assert.match(text, /don.t confirm/i, `page: ${text}`);
    assert.equal(text.includes(STRANGER.credential_fingerprint), false, "the stranger's fingerprint is not offered for comparison");
    assert.equal(text.includes(STRANGER.model), false, "nor the stranger's model");
    assert.equal(await main.getByRole("button").count(), 0, "no 'Back to the app' (the app stops without the callback)");
  },
);

test(
  "P78G-2: a registration whose own POST is refused as already answered says not to confirm a key in the app",
  async () => {
    const { id, url } = await keyAdd();
    // Same relaxation as ceremony.test.ts (the virtual authenticator refuses enforced credProtect).
    overrideGet(id, (j) => {
      j.options.extensions.enforceCredentialProtectionPolicy = false;
    });
    // TM-R53: another key answered between the page's GET and the user's tap.
    s.override(
      (m, u) => m === "POST" && u.pathname === `/v1/ceremonies/${id}`,
      (route) =>
        route.fulfill({
          status: 410,
          contentType: "application/json",
          body: JSON.stringify({ error: { code: "ceremony_expired", message: "gone", retry_after_s: null, details: {} } }),
        }),
    );
    await open(url);
    const main = s.page.locator("main");
    const auth = await s.addAuthenticator([]);
    await main.getByRole("button", { name: "Use security key" }).click();
    await main.getByText(/expired or was already answered/).waitFor();
    const text = await main.innerText();
    await s.removeAuthenticator(auth);
    // Before the fix: "... Start again in the app. Nothing was confirmed. You can close this page."
    // The app, on return, GETs the ceremony and asked the user to confirm the stranger's key.
    assert.match(text, /don.t confirm/i, `page: ${text}`);
  },
);
