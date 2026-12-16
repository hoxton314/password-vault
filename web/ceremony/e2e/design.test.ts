// Design 15.1 (S-Ceremony / S-Ceremony-Phone): every state of the page the server can reach, at the
// board sizes 1280×800 and 390×844, under the real CSP. Checks in each state: no CSP / Trusted Types
// violation, the self-hosted fonts loaded (document.fonts), the header names the page's own host,
// no inline style anywhere. With PVAULT_E2E_SHOTS=<dir> it also writes a screenshot per state and
// size there (for comparing with the boards; not committed).
//
// Enrolment and step-up run against the real server (harness); the rest uses answers replaced in
// the browser (a registration's POST only passes with a real YubiKey's attestation, and the error
// states need the server's error bodies on demand).

import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { after, before, test } from "node:test";
import type { Route } from "playwright-core";
import { type Harness, startHarness } from "./harness.js";
import { ORIGIN, RP_HOST, type Session, openSession, until } from "./support.js";

const BINARY = process.env["PVAULT_CEREMONY_HARNESS"] ?? "";
const STATIC_DIR = process.env["PVAULT_CEREMONY_DIST"] ?? "";
const SHOTS = process.env["PVAULT_E2E_SHOTS"] ?? "";

const SIZES = [
  { name: "1280", width: 1280, height: 800 },
  { name: "390", width: 390, height: 844 },
] as const;

let h: Harness;
let s: Session;

before(async () => {
  h = await startHarness(BINARY, STATIC_DIR);
  s = await openSession(h.state.api_base);
  if (SHOTS !== "") mkdirSync(SHOTS, { recursive: true });
});

after(async () => {
  await s?.close();
  await h?.stop();
});

async function open(url: string) {
  await s.freshTabAfterCallback();
  await s.page.setViewportSize({ width: 1280, height: 800 });
  await s.page.goto("about:blank");
  return s.page.goto(url);
}

const main = () => s.page.locator("main");
const callbackOf = (id: string) => `pvault-auth://ceremony-done?id=${id}`;
const newId = () => randomBytes(16).toString("base64url");
const idOf = (url: string) => new URL(url).hash.slice("#id=".length);

/** The checks every state passes, then a screenshot at both sizes. */
async function capture(state: string): Promise<void> {
  const page = s.page;
  const fonts = await page.evaluate(async () => {
    await document.fonts.ready;
    const out: string[] = [];
    document.fonts.forEach((f) => {
      if (f.status === "loaded") out.push(`${f.family.replace(/"/g, "")} ${f.weight}`);
    });
    return out;
  });
  assert.ok(fonts.includes("Space Grotesk 400"), `${state}: Space Grotesk loaded (${fonts.join(", ")})`);
  assert.ok(fonts.includes("Space Grotesk 700"), `${state}: Space Grotesk Bold loaded (${fonts.join(", ")})`);
  assert.ok(
    fonts.some((f) => f.startsWith("Fira Code")),
    `${state}: Fira Code loaded (${fonts.join(", ")})`,
  );
  const look = await page.evaluate(() => ({
    host: document.getElementById("host")?.textContent,
    family: getComputedStyle(document.body).fontFamily,
    styled: document.querySelectorAll("[style]").length,
    footer: document.querySelector("footer")?.textContent,
  }));
  assert.equal(look.host, new URL(ORIGIN).host, `${state}: the header names the page's own host`);
  assert.match(look.family, /^"?Space Grotesk"?/);
  assert.equal(look.styled, 0, `${state}: no inline style attribute`);
  assert.equal(look.footer, "Served by your own Password Vault server.");
  assert.doesNotMatch(await page.locator("body").innerText(), /10 min/, `${state}: no made-up expiry`);
  assert.deepEqual(s.problems, [], `${state}: no CSP / Trusted Types violation or page error`);

  for (const size of SIZES) {
    await page.setViewportSize({ width: size.width, height: size.height });
    // No horizontal scroll at phone width either.
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.ok(overflow <= 0, `${state} @${size.name}: horizontal overflow ${overflow}px`);
    if (SHOTS !== "") {
      const file = `${state.replace(/[^a-z0-9]+/gi, "-").toLowerCase()}-${size.name}.png`;
      await page.screenshot({ path: join(SHOTS, file), fullPage: true, animations: "disabled" });
    }
  }
  await page.setViewportSize({ width: 1280, height: 800 });
}

function json(route: Route, status: number, body: unknown): Promise<void> {
  return route.fulfill({ status, contentType: "application/json", body: JSON.stringify(body) });
}

/** A synthetic ceremony answered entirely in the browser: `get` for the GET, `post` for the POST. */
function fake(id: string, get: (r: Route) => Promise<void>, post?: (r: Route) => Promise<void>): void {
  s.override(
    (_m, u) => u.pathname === `/v1/ceremonies/${id}`,
    (route) => (route.request().method() === "POST" && post !== undefined ? post(route) : get(route)),
  );
}

const registration = (kind: "key_add" | "signup_register", satisfied = false) => ({
  kind,
  device_name: null,
  platform: null,
  fingerprint: null,
  options: {
    challenge: randomBytes(32).toString("base64url"),
    rp: { id: RP_HOST, name: "Password Vault" },
    user: { id: randomBytes(16).toString("base64url"), name: "synthetic", displayName: "synthetic" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }],
    authenticatorSelection: { userVerification: "required", residentKey: "discouraged" },
    attestation: "none",
    timeout: 60_000,
  },
  expires_at: Date.now() + 300_000,
  satisfied,
});

test("enrolment: compare, then done (real server)", async () => {
  const url = h.state.enrol.handoff_url;
  await open(url);
  await main().getByRole("heading", { name: "Add a new device" }).waitFor();
  assert.match(await main().innerText(), /Check that this fingerprint is the one the app shows/);
  await capture("enrol compare");

  // While the browser's own dialog is up, the page shows its progress line.
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().getByText(/Waiting for your security key/).waitFor();
  await capture("enrol waiting for key");
  await open("about:blank");

  await open(url);
  const auth = await s.addAuthenticator(h.state.credentials);
  await main().getByRole("button", { name: "Use security key" }).click();
  await until(() => s.navigations.includes(callbackOf(idOf(url))), "the enrol callback");
  await main().getByRole("heading", { name: "Key check done" }).waitFor();
  assert.doesNotMatch(await main().innerText(), /enrolled/i, "the page doesn't claim the enrolment finished");
  await capture("enrol done");
  await s.removeAuthenticator(auth);
  assert.deepEqual(await h.command("finish"), { ok: true, result: { enrolled: true } });
});

test("sign-in check (step-up): compare, then done (real server)", async () => {
  const c = await h.command("stepup export");
  assert.equal(c.ok, true, c.error);
  await open(c.result.handoff_url);
  await main().getByRole("heading", { name: "Confirm with your security key" }).waitFor();
  await capture("sign-in check stepup");
  const auth = await s.addAuthenticator(h.state.credentials);
  await main().getByRole("button", { name: "Use security key" }).click();
  await until(() => s.navigations.includes(callbackOf(idOf(c.result.handoff_url))), "the step-up callback");
  await main().getByRole("heading", { name: "Key check done" }).waitFor();
  await capture("sign-in check done");
  await s.removeAuthenticator(auth);

  // The same ceremony again: already answered (an assertion: the way back stays).
  await open(c.result.handoff_url);
  await main().getByText("This request was already answered.").waitFor();
  await capture("assertion already answered");
});

test("sign-in (login kind)", async () => {
  const id = newId();
  fake(id, (r) =>
    json(r, 200, {
      kind: "login",
      device_name: "Pixel 9",
      platform: "android",
      fingerprint: null,
      options: { challenge: "AAAA", rpId: RP_HOST },
      expires_at: Date.now() + 300_000,
      satisfied: false,
    }),
  );
  await open(`${ORIGIN}/ceremony#id=${id}`);
  await main().getByRole("heading", { name: "Sign in" }).waitFor();
  await capture("sign-in login");
});

test("add key: done, not own key, refused, already answered", async () => {
  // Done: the POST answer names the page's own credential.
  const done = newId();
  fake(
    done,
    (r) => json(r, 200, registration("key_add")),
    (r) => {
      const own = (r.request().postDataJSON() as { credential: { id: string } }).credential.id;
      return json(r, 200, {
        satisfied: true,
        registered: { credential_id: own, credential_fingerprint: "1a2b 3c4d 5e6f 7a8b", aaguid: "x", model: "YubiKey 5 Series with NFC" },
      });
    },
  );
  const auth = await s.addAuthenticator([]);
  await open(`${ORIGIN}/ceremony#id=${done}`);
  await main().getByRole("heading", { name: "Register a security key" }).waitFor();
  await capture("add key compare");
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().getByText("Your security key was registered.").waitFor();
  await capture("add key done");

  // The answer names another key: stop, nothing to compare (P78G-1).
  const other = newId();
  fake(
    other,
    (r) => json(r, 200, registration("key_add")),
    (r) => json(r, 200, { satisfied: true, registered: { credential_id: "AQID", credential_fingerprint: "ffff", aaguid: "x", model: "x" } }),
  );
  await open(`${ORIGIN}/ceremony#id=${other}`);
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().getByText(/didn't confirm the key you touched/).waitFor();
  await capture("error add key not own key");

  // Refused (422): the reason, and the button stays (the ceremony is still open).
  const refused = newId();
  fake(
    refused,
    (r) => json(r, 200, registration("key_add")),
    (r) => json(r, 422, { error: { code: "webauthn_failed", message: "x", details: { reason: "not_allowed_authenticator" } } }),
  );
  await open(`${ORIGIN}/ceremony#id=${refused}`);
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().getByText(/isn't one of the models this server accepts/).waitFor();
  assert.ok(await main().getByRole("button", { name: "Use security key" }).isEnabled());
  await capture("error refused");

  // Gone after the answer (410) for a registration: don't confirm, no way back.
  const gone = newId();
  fake(
    gone,
    (r) => json(r, 200, registration("signup_register")),
    (r) => json(r, 410, { error: { code: "ceremony_expired", message: "x" } }),
  );
  await open(`${ORIGIN}/ceremony#id=${gone}`);
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().getByText(/expired or was already answered/).waitFor();
  assert.equal(await main().getByRole("button").count(), 0);
  await capture("error registration gone after answer");
  await s.removeAuthenticator(auth);

  // Already answered when the page loads (P78G-1): no key shown, no way back.
  const answered = newId();
  fake(answered, (r) => json(r, 200, registration("key_add", true)));
  await open(`${ORIGIN}/ceremony#id=${answered}`);
  await main().getByText(/already answered by a security key/).waitFor();
  await capture("error registration already answered");
});

test("cancelled prompt can be retried", async () => {
  const id = newId();
  fake(id, (r) => json(r, 200, registration("key_add")));
  const auth = await s.addAuthenticator([], { userVerified: false });
  await open(`${ORIGIN}/ceremony#id=${id}`);
  await main().getByRole("button", { name: "Use security key" }).click();
  await main().locator(".msg-attention").waitFor({ timeout: 20_000 });
  await capture("error cancelled");
  await s.removeAuthenticator(auth);
});

test("errors on load: expired or used, unknown, broken link", async () => {
  const expired = newId();
  fake(expired, (r) => json(r, 410, { error: { code: "ceremony_expired", message: "x" } }));
  await open(`${ORIGIN}/ceremony#id=${expired}`);
  await main().getByText(/expired or was already answered/).waitFor();
  await capture("error expired or used");

  await open(`${ORIGIN}/ceremony#id=${newId()}`);
  await main().getByText(/doesn't exist/).waitFor();
  await capture("error unknown");

  await open(`${ORIGIN}/ceremony#id=abc`);
  await main().getByText(/incomplete or broken/).waitFor();
  await capture("error broken link");
});

test("loading", async () => {
  const id = newId();
  let release: () => void = () => {};
  const held = new Promise<void>((r) => (release = r));
  fake(id, async (r) => {
    await held;
    await json(r, 410, { error: { code: "ceremony_expired", message: "x" } });
  });
  await open(`${ORIGIN}/ceremony#id=${id}`);
  await main().getByText("Loading…").waitFor();
  await capture("loading");
  release();
  await main().getByText(/expired or was already answered/).waitFor();
});

// The Kreatura look (docs/KREATURA-THEME-HANDOFF.md "The Kreatura look"), chosen by the viewer's cached
// theme (read-only here): Plex Mono, the Amatic SC title (24 → 37 px), square corners, the 3 px dashed
// ring and the cut-paper primary fill, at both board sizes with everything fitting; graphite and signal
// keep exactly their look and never fetch the Kreatura fonts.
test("Kreatura look at both sizes; graphite and signal unchanged", async () => {
  const CUT = "polygon(0.8% 6%, 99% 0%, 100% 94%, 0% 100%)";
  const id = newId();
  fake(id, (r) =>
    json(r, 200, {
      kind: "login",
      device_name: "Pixel 9",
      platform: "android",
      fingerprint: null,
      options: { challenge: "AAAA", rpId: RP_HOST },
      expires_at: Date.now() + 300_000,
      satisfied: false,
    }),
  );
  const seed = (v: string) =>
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
  try {
    for (const t of ["graphite", "signal", "kreatura"] as const) {
      await open(`${ORIGIN}/ceremony#id=${id}`);
      await seed(t);
      await open(`${ORIGIN}/ceremony#id=${id}`);
      await main().getByRole("heading", { name: "Sign in" }).waitFor();
      await s.page.waitForFunction((x) => document.documentElement.getAttribute("data-theme") === x, t);
      const btn = main().getByRole("button", { name: "Use security key" });
      await btn.focus();
      await s.page.keyboard.press("Shift+Tab");
      await s.page.keyboard.press("Tab");
      const l = await s.page.evaluate(async () => {
        await document.fonts.ready;
        const cs = (e: Element, p?: string) => getComputedStyle(e, p);
        const h = document.querySelector("h1")!;
        const b = document.activeElement as HTMLElement;
        const fetched: string[] = [];
        document.fonts.forEach((f) => {
          if (f.status !== "unloaded" && /Plex|Amatic/.test(f.family)) fetched.push(`${f.family.replace(/"/g, "")} ${f.weight}`);
        });
        return {
          ui: cs(document.body).fontFamily.split(",")[0],
          mono: cs(document.querySelector(".host")!).fontFamily.split(",")[0],
          title: [cs(h).fontFamily.split(",")[0], cs(h).fontWeight, cs(h).fontSize, cs(h).lineHeight, cs(h).letterSpacing],
          radius: [cs(b).borderTopLeftRadius, cs(document.querySelector(".facts, .msg")!).borderTopLeftRadius],
          ring: [b.className, cs(b).outlineStyle, cs(b).outlineWidth, cs(b).outlineOffset, cs(b).clipPath],
          fill: { own: cs(b).backgroundColor, before: cs(b, "::before").backgroundColor, clip: cs(b, "::before").clipPath },
          fetched: fetched.sort(),
        };
      });
      if (t === "kreatura") {
        assert.deepEqual(l, {
          ui: '"IBM Plex Mono"',
          mono: '"IBM Plex Mono"',
          title: ['"Amatic SC"', "700", "37px", "35.15px", "0.74px"],
          radius: ["0px", "0px"],
          ring: ["btn btn-primary", "dashed", "3px", "3px", "none"],
          fill: { own: "rgba(0, 0, 0, 0)", before: "rgb(226, 207, 160)", clip: CUT },
          fetched: l.fetched,
        });
        for (const f of ["IBM Plex Mono 400", "Amatic SC 700"]) assert.ok(l.fetched.includes(f), `${f} fetched (${l.fetched.join(", ")})`);
      } else {
        assert.deepEqual(l, {
          ui: '"Space Grotesk"',
          mono: '"Fira Code"',
          title: ['"Space Grotesk"', "700", "24px", "30px", "-0.24px"],
          radius: ["4px", "6px"],
          ring: ["btn btn-primary", "solid", "2px", "3px", "none"],
          fill: { own: t === "signal" ? "rgb(255, 106, 0)" : "rgb(157, 139, 255)", before: "rgba(0, 0, 0, 0)", clip: "none" },
          fetched: [],
        });
      }
      for (const size of SIZES) {
        await s.page.setViewportSize({ width: size.width, height: size.height });
        const bad = await s.page.evaluate(() => {
          const out: string[] = [];
          const w = document.documentElement.clientWidth;
          if (document.documentElement.scrollWidth > w) out.push(`page ${document.documentElement.scrollWidth} > ${w}`);
          for (const e of Array.from(document.querySelectorAll<HTMLElement>("button, h1, .wordmark, .host, .fact dt, .fact dd, .msg-text, .what, .hint"))) {
            if (e.getClientRects().length === 0) continue;
            if (e.getBoundingClientRect().right > w + 0.5 || e.scrollWidth > e.clientWidth + 1) out.push(`${e.className} "${(e.textContent ?? "").slice(0, 30)}"`);
          }
          return out;
        });
        assert.deepEqual(bad, [], `${t} @${size.name}: everything fits`);
        if (SHOTS !== "") await s.page.screenshot({ path: join(SHOTS, `theme-${t}-${size.name}.png`), fullPage: true, animations: "disabled" });
      }
      await s.page.setViewportSize({ width: 1280, height: 800 });
      assert.deepEqual(s.problems, [], `${t}: no CSP / Trusted Types violation or page error`);
    }
  } finally {
    await s.page.evaluate(() => new Promise((r) => (indexedDB.deleteDatabase("pvault-viewer").onsuccess = r)));
  }
});
