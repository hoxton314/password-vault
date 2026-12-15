// Passkey provider end to end (PLAN §4 "Passkeys (D5b)", TM-R26, DC-7): a synthetic https site
// (login.example.test) calls `navigator.credentials.create` then `get`; the in-page bubble ("Save
// passkey?" / "Use passkey?") answers, its "Verify" opens the passkey window where the MP is typed (C2:
// every use, UV = 1), and the site's own verifier (WebCrypto) checks clientDataJSON, the RP ID hash,
// the flags and the ES256 signature. A get without the MP is impossible. The bubble ignores clicks
// while it isn't armed, while covered or faded, and re-arms after a move; a lock closes it. The window
// is the fallback where the bubble can't be shown (measured cases below). An RP ID of another domain
// never reaches the vault (the browser's own WebAuthn answers and refuses), and a cross-origin iframe
// without `allow="publickey-credentials-get"` gets nothing from the vault either.

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { shot, siteTheme } from "./shots.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";
import { clickAndWaitClose, clickClosing } from "./support.js";

const RP = "example.test";

// The test site: its own registration/sign-in code and verifier, in the page.
const PK_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Passkey site</title></head><body>
<h1>Passkey site</h1>
<script>
const enc = new TextEncoder();
const b64u = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\\+/g, "-").replace(/\\//g, "_").replace(/=+$/, "");
const sha = async (b) => new Uint8Array(await crypto.subtle.digest("SHA-256", b));
const eq = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
function derToRaw(der) {
  let i = 2;
  const int = () => { const len = der[i + 1]; let v = der.slice(i + 2, i + 2 + len); i += 2 + len;
    while (v.length > 32 && v[0] === 0) v = v.slice(1); const o = new Uint8Array(32); o.set(v, 32 - v.length); return o; };
  const r = int(), s = int(); const out = new Uint8Array(64); out.set(r); out.set(s, 32); return out;
}
async function checkClientData(cdjBuf, type, challenge) {
  const cd = JSON.parse(new TextDecoder().decode(cdjBuf));
  if (cd.type !== type) throw new Error("type " + cd.type);
  if (cd.origin !== location.origin) throw new Error("origin " + cd.origin);
  if (cd.challenge !== b64u(challenge)) throw new Error("challenge");
  if (cd.crossOrigin !== false) throw new Error("crossOrigin");
}
async function checkAuthData(ad, rpId) {
  if (!eq(ad.slice(0, 32), await sha(enc.encode(rpId)))) throw new Error("rpIdHash");
  return { up: !!(ad[32] & 1), uv: !!(ad[32] & 4), be: !!(ad[32] & 8), bs: !!(ad[32] & 16), counter: new DataView(ad.buffer, ad.byteOffset + 33, 4).getUint32(0) };
}
window.pk = {
  async create(rpId, uv) {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.create({ publicKey: {
      rp: { id: rpId, name: "Passkey Site" }, user: { id: enc.encode("user-42"), name: "carol", displayName: "Carol" },
      challenge, pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", userVerification: uv }, attestation: "none" },
      signal: AbortSignal.timeout(60000) });
    await checkClientData(cred.response.clientDataJSON, "webauthn.create", challenge);
    const ad = new Uint8Array(cred.response.getAuthenticatorData());
    const flags = await checkAuthData(ad, rpId);
    if (!(ad[32] & 64)) throw new Error("AT");
    if (!eq(ad.slice(37, 53), new Uint8Array(16))) throw new Error("aaguid");
    window.stored = { id: cred.rawId, spki: cred.response.getPublicKey(), rpId };
    return { flags, alg: cred.response.getPublicKeyAlgorithm(), isPkc: cred instanceof PublicKeyCredential,
             attachment: cred.authenticatorAttachment, idLen: cred.rawId.byteLength, json: cred.toJSON().type };
  },
  async get(uv) {
    const challenge = crypto.getRandomValues(new Uint8Array(32));
    const cred = await navigator.credentials.get({ publicKey: { challenge, rpId: window.stored.rpId,
      allowCredentials: [{ type: "public-key", id: window.stored.id }], userVerification: uv },
      signal: AbortSignal.timeout(60000) });
    await checkClientData(cred.response.clientDataJSON, "webauthn.get", challenge);
    const ad = new Uint8Array(cred.response.authenticatorData);
    const flags = await checkAuthData(ad, window.stored.rpId);
    const key = await crypto.subtle.importKey("spki", window.stored.spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    const signed = new Uint8Array([...ad, ...(await sha(cred.response.clientDataJSON))]);
    const ok = await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRaw(new Uint8Array(cred.response.signature)), signed);
    return { ok, flags, sameId: eq(new Uint8Array(cred.rawId), new Uint8Array(window.stored.id)),
             userHandle: new TextDecoder().decode(cred.response.userHandle) };
  },
  async attempt(kind, rpId) {
    try {
      const publicKey = kind === "create"
        ? { rp: { id: rpId, name: "x" }, user: { id: enc.encode("u"), name: "u", displayName: "u" },
            challenge: new Uint8Array(32), pubKeyCredParams: [{ type: "public-key", alg: -7 }] }
        : { challenge: new Uint8Array(32), rpId };
      await navigator.credentials[kind]({ publicKey, signal: AbortSignal.timeout(8000) });
      return "resolved";
    } catch (e) { return e.name; }
  },
};
</script></body></html>`;

// A login.example.test page with a cross-origin iframe of other.example.test, without delegation.
// With `delegate`, the iframe gets `allow="publickey-credentials-create; publickey-credentials-get"`;
// `size` sets the iframe's size (a small one has no room for the bubble).
function framing(delegate: boolean, size = { w: 480, h: 320 }): (req: IncomingMessage, res: ServerResponse) => void {
  return (req, res) => {
    const port = req.socket.localPort;
    const allow = delegate ? ' allow="publickey-credentials-create; publickey-credentials-get"' : "";
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(`<!doctype html><html><head><meta charset="utf-8"><title>Framing</title></head><body>
<iframe id="f" src="https://other.example.test:${port}/pk"${allow} width="${size.w}" height="${size.h}"></iframe></body></html>`);
  };
}

/** The passkey page with extra response headers (measured fallback cases). */
function withHeaders(headers: Record<string, string>, body = PK_PAGE): (req: IncomingMessage, res: ServerResponse) => void {
  return (_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", ...headers });
    res.end(body);
  };
}

let v: Vault;
let windows = 0;

type Pk = {
  create(rp: string, uv: string): Promise<{ flags: Record<string, boolean | number>; alg: number; isPkc: boolean; attachment: string; idLen: number; json: string }>;
  get(uv: string): Promise<{ ok: boolean; flags: Record<string, boolean | number>; sameId: boolean; userHandle: string }>;
  attempt(kind: string, rp: string): Promise<string>;
};

async function openPk(path = "/pk", host = "login.example.test"): Promise<Page> {
  const page = await v.context.newPage();
  await page.goto(v.sites.url("https", host, path));
  await page.waitForFunction(() => (window as unknown as { pk?: unknown }).pk !== undefined || document.querySelector("iframe") !== null);
  return page;
}

async function otherFrame(page: Page): Promise<Frame> {
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().includes("other.example.test"));
    if (f && (await f.evaluate(() => (window as unknown as { pk?: unknown }).pk !== undefined).catch(() => false))) return f;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("frame not loaded");
}

function passkeyWindow(timeout = 30_000): Promise<Page> {
  return v.context.waitForEvent("page", { predicate: (p) => p.url().includes("/pages/passkey.html"), timeout });
}

/** The bubble's frame in `page` (any depth) once it shows a view. */
async function bubble(page: Page, timeoutMs = 15_000): Promise<Frame> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const f = page.frames().find((x) => x.url().includes("/passkey-bubble.html"));
    if (f && (await f.locator('[data-testid="pkb"][data-state]').count().catch(() => 0)) > 0) return f;
    if (Date.now() > deadline) throw new Error("no passkey bubble");
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function hasBubble(page: Page): Promise<boolean> {
  for (const f of page.frames()) {
    if (await f.evaluate(() => document.querySelector("[data-pvault-passkey-bubble]") !== null).catch(() => false)) return true;
  }
  return false;
}

async function armed(f: Frame, timeout = 10_000): Promise<void> {
  await f.locator('[data-testid="pkb"][data-armed="true"]').waitFor({ state: "attached", timeout });
}

/** Verify in the bubble → the MP in the window → confirm. */
async function verifyWithMp(f: Frame, mp: string): Promise<Page> {
  await armed(f);
  const win = passkeyWindow();
  await f.getByTestId("pkb-verify").click();
  await f.getByTestId("pkb-window").waitFor({ timeout: 10_000 });
  const w = await win;
  await w.getByTestId("pk-form").waitFor({ state: "visible" });
  await w.getByTestId("pk-mp").fill(mp);
  await clickClosing(w, w.getByTestId("pk-confirm"));
  return w;
}

/**
 * Starts a get in `frame` and reports which UI answered it (the bubble in `page`, or the window), then
 * cancels it; the page gets NotAllowedError either way.
 */
async function whichUi(page: Page, frame: Frame | Page): Promise<"bubble" | "window"> {
  const win = passkeyWindow(12_000).catch(() => null);
  const res = frame.evaluate(async (rp) => {
    try {
      await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: rp }, signal: AbortSignal.timeout(30_000) });
      return "resolved";
    } catch (e) {
      return (e as Error).name;
    }
  }, RP);
  let ui: "bubble" | "window";
  const b = await bubble(page, 2_500).catch(() => null);
  if (b) {
    ui = "bubble";
    await b.getByTestId("pkb-cancel").click();
  } else {
    const w = await win;
    if (!w) throw new Error("neither the bubble nor the window");
    ui = "window";
    await clickAndWaitClose(w, w.getByTestId("pk-cancel"));
  }
  assert.equal(await res, "NotAllowedError");
  return ui;
}

describe("passkeys (real server, synthetic site)", () => {
  before(async () => {
    v = await startVault({
      routes: {
        "/pk": html(PK_PAGE),
        "/framing": framing(false),
        "/framing-allowed": framing(true),
        "/framing-small": framing(true, { w: 300, h: 200 }),
        "/pk-hidden-root": html(PK_PAGE.replace("<head>", "<head><style>html{display:none}</style>")),
        "/pk-csp": withHeaders({ "content-security-policy": "default-src 'self'; script-src 'unsafe-inline'; frame-src 'none'; child-src 'none'" }),
        "/pk-coep": withHeaders({ "cross-origin-embedder-policy": "require-corp", "cross-origin-opener-policy": "same-origin" }),
      },
    });
    await v.enrol();
    v.context.on("page", (p) => {
      if (p.url().includes("/pages/passkey.html")) windows++;
    });
  });

  after(async () => {
    await v?.close();
  });

  it("create and get through the bubble: Verify → MP in the window; UV set, the site's WebCrypto verifies", async () => {
    const page = await openPk();
    const created = page.evaluate((rp) => (window as unknown as { pk: Pk }).pk.create(rp, "preferred"), RP);
    const b = await bubble(page);
    assert.equal(await b.locator('[data-testid="pkb"]').getAttribute("data-op"), "create");
    assert.equal(await b.getByTestId("pkb-rp").textContent(), RP);
    assert.equal(await b.locator('input[type="password"]').count(), 0, "never an MP field in the page (DC-7)");
    assert.equal(await b.getByTestId("pkb-confirm").count(), 0, "standalone: no confirm without Verify");
    // Board 14 E-InPage "Save passkey?" (standalone): the question, the RP ID in mono, "Verify and save"
    // and the caption that the MP is only asked in the extension's window.
    assert.equal((await b.locator(".pkb-title").textContent())?.trim(), "Save a passkey?");
    assert.equal((await b.getByTestId("pkb-verify").textContent())?.trim(), "Verify and save");
    assert.equal(
      await b.getByTestId("pkb-caption").textContent(),
      "This browser is set up on its own, so a Password Vault window opens for your master password. It's never asked inside this page.",
    );
    assert.match(await b.getByTestId("pkb-rp").evaluate((e) => getComputedStyle(e).fontFamily), /^"?Fira Code"?,/);
    await siteTheme(page, "dark");
    await armed(b);
    await shot(page, "passkey-save-standalone-dark");
    const w = await verifyWithMp(b, v.harness.mp());
    const c = await created;
    assert.deepEqual(c.flags, { up: true, uv: true, be: true, bs: true, counter: 0 }, "UV = 1 after the MP although the site only prefers it");
    assert.equal(c.alg, -7);
    assert.equal(c.isPkc, true, "instanceof PublicKeyCredential");
    assert.equal(c.attachment, "platform");
    assert.equal(c.idLen, 32);
    assert.equal(c.json, "public-key");
    await w.waitForEvent("close", { timeout: 10_000 }).catch(() => undefined);
    await page.waitForFunction(() => document.querySelector("[data-pvault-passkey-bubble]") === null, undefined, { timeout: 10_000 });

    const got = page.evaluate(() => (window as unknown as { pk: Pk }).pk.get("discouraged"));
    const b2 = await bubble(page);
    assert.equal(await b2.locator('[data-testid="pkb"]').getAttribute("data-op"), "get");
    assert.equal((await b2.locator(".pkb-title").textContent())?.trim(), "Sign in with a passkey?");
    assert.equal((await b2.getByTestId("pkb-verify").textContent())?.trim(), "Verify");
    await b2.getByTestId("pkb-account-0").check();
    await armed(b2);
    await shot(page, "passkey-get-standalone-dark");
    await verifyWithMp(b2, v.harness.mp());
    const g = await got;
    assert.equal(g.ok, true, "the site's WebCrypto verifier accepts the signature");
    assert.deepEqual(g.flags, { up: true, uv: true, be: true, bs: true, counter: 0 });
    assert.equal(g.sameId, true);
    assert.equal(g.userHandle, "user-42");
    await page.close();
  });

  it("a get without the MP is impossible: the window refuses to sign, Cancel → NotAllowedError", async () => {
    const page = await openPk();
    await page.evaluate(() => {
      const w = window as unknown as { stored?: unknown; p?: Promise<string> };
      w.p = navigator.credentials
        .get({ publicKey: { challenge: new Uint8Array(32), rpId: "example.test", userVerification: "discouraged" } })
        .then(() => "resolved", (e: Error) => e.name);
    });
    const b = await bubble(page);
    await armed(b);
    const win = passkeyWindow();
    await b.getByTestId("pkb-verify").click();
    const w = await win;
    await w.getByTestId("pk-form").waitFor({ state: "visible" });
    await w.getByTestId("pk-confirm").click(); // no MP typed
    await w.locator(".status.danger").getByText(/master password/).waitFor({ timeout: 15_000 });
    const pending = await page.evaluate(() => Promise.race([(window as unknown as { p: Promise<string> }).p, new Promise((r) => setTimeout(() => r("pending"), 300))]));
    assert.equal(pending, "pending", "nothing signed without the MP");
    // The window closes as Cancel answers; the page must still get NotAllowedError.
    await clickAndWaitClose(w, w.getByTestId("pk-cancel"));
    assert.equal(await page.evaluate(() => (window as unknown as { p: Promise<string> }).p), "NotAllowedError");
    assert.equal(await hasBubble(page), false, "the bubble went with the request");
    await page.close();
  });

  it("the bubble ignores clicks until armed, while covered or faded, and re-arms after a move", async () => {
    const page = await openPk();
    const res = page.evaluate(async () => {
      try {
        await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "example.test" }, signal: AbortSignal.timeout(60_000) });
        return "resolved";
      } catch (e) {
        return (e as Error).name;
      }
    });
    const b = await bubble(page);
    assert.equal(await b.locator('[data-testid="pkb"]').getAttribute("data-armed"), "false", "not armed at first");
    assert.equal(await b.getByTestId("pkb-verify").isDisabled(), true);
    await armed(b);
    // Covered by the page: no longer armed, and a click there hits the page's overlay.
    // A popover is in the top layer, above any z-index (the clickjacking overlay of DC-7).
    await page.evaluate(() => {
      const d = document.createElement("div");
      d.id = "cover";
      d.setAttribute("popover", "manual");
      d.style.cssText = "position:fixed;inset:0;width:100vw;height:100vh;margin:0;border:0;padding:0;background:rgba(255,255,255,0.01)";
      document.body.append(d);
      (d as HTMLElement & { showPopover(): void }).showPopover();
    });
    await b.locator('[data-testid="pkb"][data-armed="false"]').waitFor({ state: "attached", timeout: 5_000 });
    const before = windows;
    const box = await page.evaluate(() => {
      const h = document.querySelector("[data-pvault-passkey-bubble]") as HTMLElement;
      const r = h.getBoundingClientRect();
      return { x: r.right - 30, y: r.bottom - 20 };
    });
    await page.mouse.click(box.x, box.y);
    await new Promise((r) => setTimeout(r, 1_000));
    assert.equal(await b.locator('[data-testid="pkb"]').getAttribute("data-armed"), "false", "covered: stays unarmed");
    assert.equal(windows, before, "a click on the covered bubble does nothing");
    await page.evaluate(() => document.getElementById("cover")!.remove());
    await armed(b);
    // Faded by the page (opacity on our host): unarmed.
    await page.evaluate(() => ((document.querySelector("[data-pvault-passkey-bubble]") as HTMLElement).style.opacity = "0.3"));
    await b.locator('[data-testid="pkb"][data-armed="false"]').waitFor({ state: "attached", timeout: 5_000 });
    await page.evaluate(() => ((document.querySelector("[data-pvault-passkey-bubble]") as HTMLElement).style.opacity = "1"));
    await armed(b);
    // Moved: the 600 ms start again.
    await page.evaluate(() => ((document.querySelector("[data-pvault-passkey-bubble]") as HTMLElement).style.top = "40px"));
    await b.locator('[data-testid="pkb"][data-armed="false"]').waitFor({ state: "attached", timeout: 5_000 });
    await armed(b);
    await b.getByTestId("pkb-cancel").click();
    assert.equal(await res, "NotAllowedError");
    await page.close();
  });

  it("no oracle (P4C-1, bubble): an unknown id, the vault's passkeys, a locked vault: same bubble, options read once", async () => {
    const run = async (unknownId: boolean): Promise<{ reads: number; outcome: string; bubble: boolean }> => {
      const page = await openPk();
      const r = page.evaluate(async (unknown) => {
        let reads = 0;
        const publicKey = {
          rpId: "example.test",
          allowCredentials: unknown ? [{ type: "public-key" as const, id: crypto.getRandomValues(new Uint8Array(32)).buffer }] : [],
          get challenge() {
            reads++;
            return new Uint8Array(32);
          },
        };
        const ctl = new AbortController();
        const p = navigator.credentials.get({ publicKey, signal: ctl.signal }).then(() => "resolved", (e: Error) => e.name);
        await new Promise((res) => setTimeout(res, 2_000));
        const seen = reads;
        ctl.abort();
        return { reads: seen, outcome: await p };
      }, unknownId);
      const shown = (await bubble(page, 2_000).catch(() => null)) !== null;
      const out = { ...(await r), bubble: shown };
      await page.close();
      return out;
    };
    const unknown = await run(true);
    const known = await run(false);
    await v.lock();
    await v.waitForState("locked");
    const locked = await run(false);
    await v.unlock();
    await v.waitForState("unlocked");
    for (const [name, r] of Object.entries({ unknown, known, locked })) assert.deepEqual(r, { reads: 1, outcome: "AbortError", bubble: true }, name);
  });

  it("a lock closes the bubble and ends the request", async () => {
    const page = await openPk();
    const res = page.evaluate(async () => {
      try {
        await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "example.test" } });
        return "resolved";
      } catch (e) {
        return (e as Error).name;
      }
    });
    await bubble(page);
    await v.lock();
    assert.equal(await res, "NotAllowedError");
    await page.waitForFunction(() => document.querySelector("[data-pvault-passkey-bubble]") === null, undefined, { timeout: 10_000 });
    await v.unlock();
    await v.waitForState("unlocked");
    await page.close();
  });

  it("fallback to the window (measured): a frame too small for the bubble, a page that hides its root", async () => {
    const small = await openPk("/framing-small");
    assert.equal(await whichUi(small, await otherFrame(small)), "window", "a 300×200 delegated iframe");
    await small.close();
    const hidden = await openPk("/pk-hidden-root");
    assert.equal(await whichUi(hidden, hidden), "window", "html { display: none }");
    await hidden.close();
  });

  it("measured: page CSP frame-src 'none' and COEP require-corp", async () => {
    const csp = await openPk("/pk-csp");
    const cspUi = await whichUi(csp, csp);
    await csp.close();
    const coep = await openPk("/pk-coep");
    const coepUi = await whichUi(coep, coep);
    await coep.close();
    console.log(`measurement: passkey bubble under CSP frame-src 'none': ${cspUi}; under COEP require-corp: ${coepUi}`);
    assert.equal(cspUi, MEASURED.csp);
    assert.equal(coepUi, MEASURED.coep);
  });

  it("the window when forced (dev hook, as where no bubble fits): the MP there, then credential", async () => {
    await v.sw.evaluate(() => (globalThis as unknown as { __pvaultDebug: { passkeyUi(x: string): void } }).__pvaultDebug.passkeyUi("window"));
    try {
      const page = await openPk();
      const win = passkeyWindow();
      const got = page.evaluate(async () => {
        const c = (await navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "example.test", userVerification: "preferred" } })) as PublicKeyCredential;
        const ad = new Uint8Array((c.response as AuthenticatorAssertionResponse).authenticatorData);
        return { uv: (ad[32]! & 4) !== 0 };
      });
      const w = await win;
      await w.getByTestId("pk-form").waitFor({ state: "visible" });
      assert.equal(await hasBubble(page), false);
      await w.getByTestId("pk-mp").fill(v.harness.mp());
      await clickClosing(w, w.getByTestId("pk-confirm"));
      assert.deepEqual(await got, { uv: true });
      await page.close();
    } finally {
      await v.sw.evaluate(() => (globalThis as unknown as { __pvaultDebug: { passkeyUi(x: string): void } }).__pvaultDebug.passkeyUi("auto"));
    }
  });

  it("an RP ID of another domain never reaches the vault: no bubble, no window, the browser refuses", async () => {
    const page = await openPk();
    const before = windows;
    for (const kind of ["create", "get"] as const) {
      const r = await page.evaluate(([k, rp]) => (window as unknown as { pk: Pk }).pk.attempt(k!, rp!), [kind, "other.test"]);
      assert.ok(["SecurityError", "NotAllowedError"].includes(r), `${kind}: ${r}`);
    }
    assert.equal(windows, before, "no window opened");
    assert.equal(await hasBubble(page), false);
    await page.close();
  });

  it("a cross-origin iframe without delegation gets nothing from the vault", async () => {
    const page = await openPk("/framing");
    const frame = await otherFrame(page);
    const before = windows;
    for (const kind of ["create", "get"] as const) {
      const r = await frame.evaluate(([k, rp]) => (window as unknown as { pk: Pk }).pk.attempt(k!, rp!), [kind, "other.example.test"]);
      assert.notEqual(r, "resolved", `${kind}: ${r}`);
    }
    assert.equal(windows, before, "no window opened");
    assert.equal(await hasBubble(page), false);
    await page.close();
  });

  it("a delegated cross-origin iframe gets the bubble in that frame, naming both origins", async () => {
    const page = await openPk("/framing-allowed");
    const frame = await otherFrame(page);
    const before = windows;
    const r = frame.evaluate(() => (window as unknown as { pk: Pk }).pk.attempt("create", "other.example.test"));
    const b = await bubble(page).catch(async (e: Error) => {
      const info = await frame.evaluate(() => ({ w: innerWidth, h: innerHeight, vis: document.visibilityState }));
      throw new Error(`${e.message}; frames ${page.frames().map((f) => f.url()).join(" ")}; windows +${windows - before}; ${JSON.stringify(info)}`);
    });
    assert.equal(await b.getByTestId("pkb-rp").textContent(), "other.example.test");
    assert.equal(b.parentFrame()?.url().includes("other.example.test"), true, "inside the calling frame");
    const text = (await b.locator('[data-testid="pkb"]').textContent()) ?? "";
    assert.ok(text.includes(`inside ${new URL(v.sites.url("https", "login.example.test", "/")).origin}`), text);
    await verifyWithMp(b, v.harness.mp());
    assert.equal(await r, "resolved");
    await page.close();
  });

  it("the RP ID has its own line before the page-chosen user name, never clamped (review DV3-1)", async () => {
    // Was e2e-proof/dv3-1-rp-clamp.mjs: a user.name that names another site (64 characters after
    // displayText) must not push the RP ID out of the fixed-size bubble.
    const page = await openPk();
    const spoof = "alice · accounts.google.com · joins your “Google” login ·········".slice(0, 64);
    const res = page.evaluate(async ([rp, name]) => {
      try {
        await navigator.credentials.create({
          publicKey: {
            rp: { id: rp!, name: "x" },
            user: { id: new TextEncoder().encode("u"), name: name!, displayName: name! },
            challenge: new Uint8Array(32),
            pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          },
          signal: AbortSignal.timeout(30_000),
        });
        return "resolved";
      } catch (e) {
        return (e as Error).name;
      }
    }, [RP, spoof]);
    const b = await bubble(page);
    const r = await b.evaluate(() => {
      const card = document.querySelector('[data-testid="pkb"]')!.getBoundingClientRect();
      const rpEl = document.querySelector('[data-testid="pkb-rp"]') as HTMLElement;
      const sub = document.querySelector('[data-testid="pkb-sub"]') as HTMLElement;
      const rects = Array.from(rpEl.getClientRects());
      const inside = rects.every((x) => x.width > 0 && x.top >= card.top && x.bottom <= card.bottom && x.left >= card.left && x.right <= card.right);
      return {
        inside,
        lines: rects.length,
        rpFits: rpEl.scrollHeight <= rpEl.clientHeight + 1 && rpEl.scrollWidth <= rpEl.clientWidth + 1,
        rpClamp: getComputedStyle(rpEl).webkitLineClamp,
        before: (rpEl.compareDocumentPosition(sub) & Node.DOCUMENT_POSITION_FOLLOWING) !== 0,
        subClamped: sub.scrollHeight > sub.clientHeight,
        subText: sub.textContent,
        rpText: rpEl.textContent,
      };
    });
    assert.equal(r.rpText, RP);
    assert.equal(r.inside, true, `RP ID fully inside the card: ${JSON.stringify(r)}`);
    assert.equal(r.rpFits, true, "the RP ID's own box isn't cut");
    assert.equal(r.rpClamp, "none", "the RP line is never clamped");
    assert.equal(r.before, true, "the RP ID comes before the page-chosen text");
    assert.ok(r.subText?.includes("alice"), "the user name is still shown");
    assert.equal(r.subClamped, true, "the page-chosen line stays clamped");
    await b.getByTestId("pkb-cancel").click();
    assert.equal(await res, "NotAllowedError");
    await page.close();
  });
});

/** What the measurement found (see extension/README.md "Passkeys"). */
const MEASURED = { csp: "bubble", coep: "window" } as const;
