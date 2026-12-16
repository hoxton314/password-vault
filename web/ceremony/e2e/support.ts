// Browser side of the /ceremony e2e: a headless Chromium whose vault-origin (ORIGIN) requests
// are answered by the local pvault-server (through the harness's HTTP front) with the server's own
// status, headers and body. So the page runs at the real web origin (what the server's WebAuthn
// config allows for `android`) under the real CSP of api.md §1.10, without TLS or DNS tricks.

import { join } from "node:path";
import { type BrowserContext, type CDPSession, chromium, type Page, type Route } from "playwright-core";
import type { HarnessCredential } from "./harness.js";

/** The vault origin: the deployment profile's (run.mjs exports it), as the harness server's
 *  `web_origin` (pvault-core) is. */
export const ORIGIN = process.env["PVAULT_E2E_ORIGIN"] ?? "https://vault.example.com";
/** Its host: the RP ID. */
export const RP_HOST = new URL(ORIGIN).hostname;
export const ROOT = join(import.meta.dirname, "..", "..");

/** The exact CSP string of api.md §1.10. */
export const CSP =
  "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; manifest-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; require-trusted-types-for 'script'";

export interface SeenRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
}

export interface Session {
  readonly context: BrowserContext;
  /** The current tab (`newTab()` replaces it). */
  readonly page: Page;
  readonly cdp: CDPSession;
  /** Every request the page made (any origin). */
  readonly requests: SeenRequest[];
  /** CSP / Trusted Types console messages, `securitypolicyviolation` events and page errors. */
  readonly problems: string[];
  /** URLs the page tried to navigate to (renderer-initiated), e.g. the pvault-auth:// callback. */
  readonly navigations: string[];
  /** Replace the answer of matching requests (tests of the page's own rendering). */
  override(match: (method: string, url: URL) => boolean, answer: (route: Route) => Promise<void>): void;
  /** A virtual YubiKey holding `credentials` (sign counters carried over from earlier ones). */
  addAuthenticator(credentials: readonly HarnessCredential[], opts?: { userVerified?: boolean }): Promise<string>;
  removeAuthenticator(id: string): Promise<void>;
  /**
   * If the current tab navigated to the pvault-auth:// callback, closes it and opens a fresh one.
   * Such a tab may get Chromium's external-protocol prompt: invisible in headless mode, but
   * tab-modal, so it swallows every later click in that tab. The OS handler lookup before it is
   * asynchronous, so the prompt can come up after the next navigation has started, and navigating
   * the same tab away doesn't reliably dismiss it. Virtual authenticators belong to a tab: add them
   * after this.
   */
  freshTabAfterCallback(): Promise<void>;
  close(): Promise<void>;
}

export async function openSession(apiBase: string): Promise<Session> {
  const executablePath = process.env["PVAULT_CHROMIUM"];
  const browser = await chromium.launch({
    ...(executablePath ? { executablePath, args: ["--disable-dev-shm-usage", "--disable-gpu"] } : { channel: "chromium" }),
    headless: process.env["PVAULT_HEADED"] !== "1",
  });
  const context = await browser.newContext();
  const requests: SeenRequest[] = [];
  const problems: string[] = [];
  const navigations: string[] = [];
  const signCounts = new Map<string, number>();
  const overrides: { match: (m: string, u: URL) => boolean; answer: (r: Route) => Promise<void> }[] = [];

  // Anything not on the web origin is refused: the page must load nothing from elsewhere.
  await context.route(
    (u) => u.origin !== ORIGIN,
    (route) => route.abort("blockedbyclient"),
  );
  await context.route(`${ORIGIN}/**`, async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    for (const o of overrides) if (o.match(req.method(), url)) return o.answer(route);
    const headers: Record<string, string> = {};
    for (const [k, v] of Object.entries(await req.allHeaders())) {
      if (!["host", "connection", "content-length"].includes(k) && !k.startsWith(":")) headers[k] = v;
    }
    const body = req.postDataBuffer();
    const res = await fetch(`${apiBase}${url.pathname}${url.search}`, {
      method: req.method(),
      headers,
      ...(body !== null ? { body: new Uint8Array(body) } : {}),
      redirect: "manual",
    });
    const out: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      if (!["content-length", "transfer-encoding", "connection", "content-encoding"].includes(k)) out[k] = v;
    });
    await route.fulfill({ status: res.status, headers: out, body: Buffer.from(await res.arrayBuffer()) });
  });

  await context.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });

  let page: Page;
  let cdp: CDPSession;
  let calledBack = false;
  const attach = async (): Promise<void> => {
    calledBack = false;
    page = await context.newPage();
    page.on("request", (r) => requests.push({ method: r.method(), url: r.url(), headers: r.headers() }));
    page.on("console", (m) => {
      // Only policy problems: a 404/410 answer also logs a console error, which is expected here.
      if (/Content Security Policy|Trusted Type|CSP violation|Refused to/i.test(m.text())) problems.push(`console: ${m.text()}`);
    });
    page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));

    cdp = await context.newCDPSession(page);
    await cdp.send("Page.enable");
    cdp.on("Page.frameRequestedNavigation", (e: { url: string }) => {
      navigations.push(e.url);
      if (!e.url.startsWith("http")) calledBack = true;
    });
    await cdp.send("WebAuthn.enable", { enableUI: false });
  };
  await attach();

  return {
    context,
    get page() {
      return page;
    },
    get cdp() {
      return cdp;
    },
    requests,
    problems,
    navigations,
    override(match, answer) {
      overrides.push({ match, answer });
    },
    async addAuthenticator(credentials, opts = {}) {
      const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          // CTAP 2.1: credProtect, which the registration options enforce (api.md §2).
          ctap2Version: "ctap2_1",
          transport: "usb",
          hasResidentKey: false,
          hasUserVerification: true,
          isUserVerified: opts.userVerified ?? true,
          automaticPresenceSimulation: true,
        },
      });
      for (const c of credentials) {
        await cdp.send("WebAuthn.addCredential", {
          authenticatorId,
          credential: {
            credentialId: b64urlToStd(c.credential_id),
            isResidentCredential: false,
            rpId: c.rp_id,
            privateKey: c.private_key_pkcs8,
            userHandle: b64urlToStd(c.user_handle),
            signCount: Math.max(c.sign_count, signCounts.get(c.credential_id) ?? 0),
          },
        });
      }
      return authenticatorId;
    },
    async removeAuthenticator(id) {
      // The server rejects a counter that didn't go up (possible_clone, api.md §2 rule 5): keep them.
      const { credentials } = await cdp.send("WebAuthn.getCredentials", { authenticatorId: id });
      for (const c of credentials) signCounts.set(stdToB64url(c.credentialId), c.signCount);
      await cdp.send("WebAuthn.removeVirtualAuthenticator", { authenticatorId: id });
    },
    async freshTabAfterCallback() {
      if (!calledBack) return;
      const old = page;
      await attach();
      await old.close();
    },
    async close() {
      await browser.close();
    },
  };
}

export function b64urlToStd(s: string): string {
  const t = s.replace(/-/g, "+").replace(/_/g, "/");
  return t + "===".slice((t.length + 3) % 4);
}

export function stdToB64url(s: string): string {
  return s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** Waits until `pred()` is true (polling), or fails with `what`. */
export async function until(pred: () => boolean, what: string, timeoutMs = 15_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!pred()) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}
