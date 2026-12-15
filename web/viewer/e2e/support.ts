// Browser side of the viewer e2e: a headless Chromium whose vault-origin (ORIGIN) requests
// are answered by web-harness (a real pvault-server serving the built viewer) with the server's own
// status, headers and body, so the page runs at the real web origin under the real CSP of api.md
// §1.10. The request's `cookie` header and the answer's `set-cookie` are forwarded, so the session
// cookie `__Host-pvault` lives in Chromium's own jar (tests assert it). Anything not on the web
// origin is refused.
//
// The paste socket (D72, `wss://<vault host>/v1/ws`) is bridged the same way: Playwright's
// WebSocket route takes the page's socket, and a Node WebSocket (`--experimental-websocket`, set by
// run.mjs) opens the harness's `/v1/ws` with the browser's own `__Host-pvault` cookie and the page's
// Origin; frames and close codes are relayed both ways. No socket ever reaches the real host.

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
  readonly page: Page;
  readonly cdp: CDPSession;
  readonly requests: SeenRequest[];
  /** Every response the page got (status + headers). */
  readonly responses: { readonly url: string; readonly status: number; readonly headers: Readonly<Record<string, string>> }[];
  /** CSP / Trusted Types console messages, `securitypolicyviolation` events and page errors. */
  readonly problems: string[];
  /** `set-cookie` values the server sent (for the cookie checks). */
  readonly setCookies: string[];
  /** D72: every paste-socket upgrade the page made, and how each ended. */
  readonly sockets: SocketRecord[];
  /** D72: refuse every socket upgrade (a proxy that refuses WebSockets: the polling fallback). */
  refuseSockets(on: boolean): void;
  /** D72: sends a frame to every open page socket as if from the server (e.g. `{"t":"alive"}`). */
  injectFrame(frame: string): void;
  override(match: (method: string, url: URL) => boolean, answer: (route: Route, forward: () => Promise<Answer>) => Promise<void>): void;
  clearOverrides(): void;
  addAuthenticator(credentials: readonly HarnessCredential[], opts?: { presence?: boolean }): Promise<string>;
  removeAuthenticator(id: string): Promise<void>;
  /** A fresh page in the same context (same cookies and IndexedDB), with the same listeners. */
  close(): Promise<void>;
}

export interface SocketRecord {
  readonly url: string;
  readonly at: number;
  /** Whether the upstream (harness) accepted the upgrade. */
  upstreamOpen: boolean;
  /** The close code the page sent (its own close), or null. */
  pageClosed: number | null;
  /** The close code the server sent, or null. */
  serverClosed: number | null;
  /** Server frames relayed to the page (JSON strings; nudges only). */
  readonly frames: string[];
}

export interface Answer {
  readonly status: number;
  readonly headers: Record<string, string>;
  readonly body: Buffer;
}

export async function openSession(apiBase: string, opts: { viewport?: { width: number; height: number } } = {}): Promise<Session> {
  const executablePath = process.env["PVAULT_CHROMIUM"];
  const browser = await chromium.launch({
    ...(executablePath ? { executablePath, args: ["--disable-dev-shm-usage", "--disable-gpu"] } : { channel: "chromium" }),
    headless: process.env["PVAULT_HEADED"] !== "1",
  });
  const context = await browser.newContext({
    viewport: opts.viewport ?? { width: 1440, height: 900 },
    permissions: ["clipboard-read", "clipboard-write"],
  });
  const requests: SeenRequest[] = [];
  const responses: { url: string; status: number; headers: Record<string, string> }[] = [];
  const problems: string[] = [];
  const setCookies: string[] = [];
  const signCounts = new Map<string, number>();
  let overrides: { match: (m: string, u: URL) => boolean; answer: (r: Route, f: () => Promise<Answer>) => Promise<void> }[] = [];

  await context.route(
    (u) => u.origin !== ORIGIN,
    (route) => route.abort("blockedbyclient"),
  );
  await context.route(`${ORIGIN}/**`, async (route) => {
    const req = route.request();
    const url = new URL(req.url());
    const forward = async (): Promise<Answer> => {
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
        if (!["content-length", "transfer-encoding", "connection", "content-encoding", "set-cookie"].includes(k)) out[k] = v;
      });
      const sc = res.headers.getSetCookie();
      if (sc.length > 1) throw new Error("more than one set-cookie in one answer");
      if (sc[0] !== undefined) {
        out["set-cookie"] = sc[0];
        setCookies.push(sc[0]);
      }
      return { status: res.status, headers: out, body: Buffer.from(await res.arrayBuffer()) };
    };
    for (const o of overrides) if (o.match(req.method(), url)) return o.answer(route, forward);
    const a = await forward();
    await route.fulfill({ status: a.status, headers: a.headers, body: a.body });
  });

  await context.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      console.error(`CSP violation: ${e.violatedDirective} ${e.blockedURI}`);
    });
  });

  // D72: the paste socket, bridged to the harness (see the header).
  const sockets: SocketRecord[] = [];
  let refuse = false;
  const openPage: Set<(f: string) => void> = new Set();
  const wsBase = apiBase.replace(/^http/, "ws");
  type NodeWs = { send(d: string): void; close(code?: number): void; readyState: number; addEventListener(t: string, f: (e: { data?: unknown; code?: number }) => void): void };
  const NodeWebSocket = (globalThis as unknown as { WebSocket?: new (url: string, init: { headers: Record<string, string> }) => NodeWs }).WebSocket;
  await context.routeWebSocket(/^wss?:\/\//, async (ws) => {
    const u = new URL(ws.url());
    const rec: SocketRecord = { url: `${u.pathname}${u.search}`, at: Date.now(), upstreamOpen: false, pageClosed: null, serverClosed: null, frames: [] };
    sockets.push(rec);
    if (u.origin !== ORIGIN.replace(/^https/, "wss") || u.pathname !== "/v1/ws" || refuse || NodeWebSocket === undefined) {
      // Not ours, or "a proxy refuses the upgrade" (paste.md §3): the socket closes at once.
      rec.serverClosed = 1006;
      ws.close({ code: 1011, reason: "refused" });
      return;
    }
    const cookie = (await context.cookies(ORIGIN))
      .filter((c) => c.name === "__Host-pvault")
      .map((c) => `${c.name}=${c.value}`)
      .join("; ");
    const up = new NodeWebSocket(`${wsBase}${u.pathname}${u.search}`, { headers: { cookie, origin: ORIGIN } });
    const queued: string[] = [];
    const toPage = (f: string): void => ws.send(f);
    up.addEventListener("open", () => {
      rec.upstreamOpen = true;
      openPage.add(toPage);
      for (const q of queued.splice(0)) up.send(q);
    });
    up.addEventListener("message", (e) => {
      if (typeof e.data !== "string") return;
      rec.frames.push(e.data);
      ws.send(e.data);
    });
    up.addEventListener("close", (e) => {
      openPage.delete(toPage);
      if (rec.pageClosed !== null) return;
      const code = e.code ?? 1006;
      rec.serverClosed = code;
      // A code a page can be handed (Playwright: 1000 or 3000–4999); an abnormal end reads as 1011.
      ws.close({ code: code === 1000 || (code >= 3000 && code <= 4999) ? code : 1011, reason: "" });
    });
    up.addEventListener("error", () => undefined);
    ws.onMessage((m) => {
      if (typeof m !== "string") return;
      if (up.readyState === 1) up.send(m);
      else queued.push(m);
    });
    ws.onClose((code) => {
      openPage.delete(toPage);
      if (rec.serverClosed === null) rec.pageClosed = code ?? 1005;
      try {
        up.close(1000);
      } catch {
        // Already closed.
      }
    });
  });

  const page = await context.newPage();
  page.on("request", (r) => requests.push({ method: r.method(), url: r.url(), headers: r.headers() }));
  page.on("response", (r) => responses.push({ url: r.url(), status: r.status(), headers: r.headers() }));
  page.on("console", (m) => {
    if (/Content Security Policy|Trusted Type|CSP violation|Refused to/i.test(m.text())) problems.push(`console: ${m.text()}`);
  });
  page.on("pageerror", (e) => problems.push(`pageerror: ${e.message}`));

  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable", { enableUI: false });

  return {
    context,
    page,
    cdp,
    requests,
    responses,
    problems,
    setCookies,
    sockets,
    refuseSockets(on) {
      refuse = on;
    },
    injectFrame(frame) {
      for (const f of openPage) f(frame);
    },
    override(match, answer) {
      overrides.push({ match, answer });
    },
    clearOverrides() {
      overrides = [];
    },
    async addAuthenticator(credentials, o = {}) {
      const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
        options: {
          protocol: "ctap2",
          ctap2Version: "ctap2_1",
          transport: "usb",
          hasResidentKey: false,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: o.presence ?? true,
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

/** The read-only allowlist (D38, api.md §4.16): every request the viewer may make, plus the static
 *  files. `ownDevice` = the base64url device id this browser enrolled as (for the self-revoke of
 *  "Forget this browser", §4.10), or null when that isn't expected. */
export function allowedRequest(method: string, url: string, ownDevices: readonly string[] = []): boolean {
  const u = new URL(url);
  if (u.origin !== ORIGIN) return false;
  const p = u.pathname;
  // D72 P6 (api.md §18.1): the paste store's routes, the viewer's one write exception (never items).
  if (pasteRequest(method, p, u.search)) return true;
  if (method === "GET") {
    return (
      p === "/" ||
      /^\/assets\/(viewer\.[0-9a-f]{16}\.(js|css)|pvault_wasm_bg\.[0-9a-f]{16}\.wasm|fonts\/[A-Za-z0-9-]+\.[0-9a-f]{16}\.ttf)$/.test(p) ||
      p === "/v1/meta" ||
      p === "/v1/sync" ||
      /^\/v1\/vaults\/[A-Za-z0-9_-]+\/(items|manifests)$/.test(p)
    );
  }
  if (method === "POST") {
    if (u.search !== "") return false;
    if (["/v1/prelogin", "/v1/auth/challenge", "/v1/auth/login", "/v1/enrol/begin", "/v1/enrol/finish", "/v1/session/refresh", "/v1/session/end"].includes(p)) return true;
    if (/^\/v1\/ceremonies\/[A-Za-z0-9_-]{22}$/.test(p)) return true;
    const m = /^\/v1\/devices\/([A-Za-z0-9_-]+)\/revoke$/.exec(p);
    return m !== null && ownDevices.includes(m[1] ?? "");
  }
  return false;
}

/** A paste-store request (api.md §18.3–18.5a), written out here independently of the page's rule. */
export function pasteRequest(method: string, p: string, search: string): boolean {
  if (search !== "") return false;
  const id = "[A-Za-z0-9_-]{22}";
  const m = (re: string): boolean => new RegExp(`^${re}$`).test(p);
  switch (method) {
    case "GET":
      return m("/v1/paste-root") || m("/v1/pastes") || m("/v1/paste-devices") || m(`/v1/pastes/${id}`) || m(`/v1/pastes/${id}/blob`);
    case "PUT":
      return m("/v1/paste-root") || m(`/v1/pastes/${id}/parts/[0-9]+`);
    case "POST":
      return m("/v1/pastes") || m(`/v1/pastes/${id}/(complete|take)`);
    case "PATCH":
    case "DELETE":
      return m(`/v1/pastes/${id}`);
    default:
      return false;
  }
}

/** Waits until `pred()` is true (polling), or fails with `what`. */
export async function until(pred: () => boolean | Promise<boolean>, what: string, timeoutMs = 20_000): Promise<void> {
  const end = Date.now() + timeoutMs;
  while (!(await pred())) {
    if (Date.now() > end) throw new Error(`timed out waiting for ${what}`);
    await new Promise((r) => setTimeout(r, 50));
  }
}
