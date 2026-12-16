// Reusable real-server flows for the e2e tests: a vault (ext-harness) + synthetic sites + Chromium with
// the dev extension, and the user flows on top (enrol in the setup tab with a CDP virtual
// authenticator, unlock/lock in the popup).
//
//   const v = await startVault();            // harness + sites + browser; the device isn't set up yet
//   await v.enrol();                         // setup tab → fingerprint → YubiKey (virtual) → unlocked
//   const popup = await v.openPopup(site);   // popup.html in a tab, with `site` as the active tab
//   await v.lock(); await v.unlock();
//   await v.close();
//
// The dev build must talk to the harness: run.mjs builds dist/dev with PVAULT_API_BASE =
// http://127.0.0.1:$PVAULT_E2E_API_PORT; a recording proxy listens there (API_PORT) in front of the
// harness, which takes any free port. Tests run one
// file at a time, so one harness at a time.
//
// The harness binary: $PVAULT_EXT_HARNESS, else the first of $CARGO_TARGET_DIR/debug/examples/,
// <repo>/target/debug/examples/ (build: `cargo build -p pvault-native --example ext-harness
// --features transport --locked`).
//
// Never log the MP or item secrets; the harness MP is read from its 0600 file when needed.

import { execFileSync } from "node:child_process";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { cpSync, existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import type { BrowserContext, CDPSession, Page, Worker } from "playwright-core";
import { type Harness, type HarnessCredential, startHarness } from "./harness.js";
import type { FakeDaemon } from "./fake-daemon.js";
import { type FakeNativeHost, installFakeNativeHost } from "./native-host.js";
import { type Handler, LOGIN_PAGE, type Sites, html, startSites } from "./sites.js";
import { API_PORT, EXTENSION_DIR, EXTENSION_ID, EXTENSION_ORIGIN, launch } from "./support.js";

const EXT_ROOT = fileURLToPath(new URL("../../../", import.meta.url));
const REPO_ROOT = join(EXT_ROOT, "..");

/** The RP ID the extension claims through its host permission (BRIEF-P4 decision 1): the
 *  deployment profile's host, as in the dev build and the harness server (run.mjs exports it; the
 *  Rust harness takes it from pvault-core). */
export const RP_ID = process.env["PVAULT_E2E_RP_ID"] ?? "vault.example.com";

/** Host names the synthetic sites answer to (all mapped to 127.0.0.1). */
export const DEFAULT_HOSTS = [
  "login.example.test",
  "shop.example.test",
  "plain.example.test",
  "never.example.test",
  "other.example.test",
] as const;

/** One login for ext-harness's seed (crates/pvault-native/examples/ext-harness-seed.example.json). */
export interface SeedLogin {
  readonly title: string;
  readonly username?: string;
  readonly password?: string;
  readonly urls?: ReadonlyArray<{ readonly mode?: string; readonly value: string }>;
  readonly totp_uri?: string;
  readonly allowed_frame_origins?: ReadonlyArray<{ readonly origin: string; readonly top: string }>;
}

/** F3: one identity for ext-harness's seed (crates/pvault-native tests/support/ext_harness.rs). */
export interface SeedIdentity {
  readonly type: "identity";
  readonly title: string;
  readonly sensitive?: boolean;
  readonly given_name?: string;
  readonly family_name?: string;
  readonly emails?: readonly string[];
  readonly phones?: readonly string[];
  readonly address?: { readonly line1: string; readonly line2?: string; readonly city: string; readonly region?: string; readonly postal_code: string; readonly country: string };
  readonly company?: string;
  readonly birth_date?: string;
  readonly national_id?: string;
  readonly passport_no?: string;
  readonly licence_no?: string;
}

/**
 * The default seed. `.test` names are port-strict (url-matching.md §2), so `host` rules carry the
 * sites' real ports. Passwords are synthetic.
 */
export function defaultSeed(sites: Sites): SeedLogin[] {
  const https = (host: string): string => `https://${host}:${sites.httpsPort}/`;
  return [
    {
      title: "Example Login",
      username: "alice@example.test",
      password: "synthetic-Kq7!vRw2-pass",
      urls: [{ mode: "host", value: https("login.example.test") }],
      totp_uri: "otpauth://totp/Example:alice@example.test?secret=JBSWY3DPEHPK3PXP&issuer=Example",
    },
    { title: "Example Shop A", username: "shopper-a", password: "synthetic-Shop-A-41x", urls: [{ mode: "host", value: https("shop.example.test") }] },
    { title: "Example Shop B", username: "shopper-b", password: "synthetic-Shop-B-77y", urls: [{ mode: "host", value: https("shop.example.test") }] },
    {
      title: "Plain HTTP site",
      username: "plain-user",
      password: "synthetic-Plain-3m1",
      urls: [{ mode: "host", value: `http://plain.example.test:${sites.httpPort}/` }],
    },
    { title: "Never fill", username: "never-user", password: "synthetic-Never-0q0", urls: [{ mode: "never", value: https("never.example.test") }] },
  ];
}

export interface StartVaultOptions {
  /** A seed file path, or a function of the running sites (default: defaultSeed). */
  readonly seed?: string | ((sites: Sites) => Array<SeedLogin | SeedIdentity>);
  /** Site host names (default DEFAULT_HOSTS). */
  readonly hosts?: readonly string[];
  /** Extra routes for the sites (default has /login = LOGIN_PAGE and /plain). */
  readonly routes?: Readonly<Record<string, Handler>>;
  /** Install the fake native-messaging host (native-host.ts) into the profile before launch. */
  readonly nativeHost?: boolean;
  /** D65: install the fake native host as a relay to this fake desktop daemon (protocol v2). */
  readonly nativeDaemon?: FakeDaemon;
  /**
   * Dev build variant with these expected server IPs (PVAULT_EXPECTED_IPS), built into a temp dir.
   * The API base stays the harness; e.g. ["10.0.0.1"] makes every API response a mismatch.
   */
  readonly expectedIps?: readonly string[];
  /**
   * D72: `false` = a dev variant without the host permission for the API's WebSocket origin (build.mjs
   * PVAULT_WS_PERMISSION=0): Chromium then doesn't report the paste socket's handshake, so the
   * extension polls (the api.md §18.6 fallback). Default: the normal build (live socket).
   */
  readonly wsPermission?: boolean;
}

/** One request the extension sent to the API (seen by the recording proxy in front of the harness). */
export interface ApiRequest {
  readonly method: string;
  readonly path: string;
}

export interface VirtualAuthenticator {
  readonly cdp: CDPSession;
  readonly authenticatorId: string;
}

export interface Vault {
  readonly context: BrowserContext;
  readonly extId: string;
  readonly harness: Harness;
  /** Every API request that reached the server, in order (method + path only). */
  readonly apiRequests: ApiRequest[];
  /**
   * Phase 6: when each `POST /v1/hibp/ranges` arrived (ms) and how many prefixes it asked. The proxy
   * answers these itself with empty ranges (no hit), so the harness never fetches from the real HIBP.
   */
  readonly hibpRequests: Array<{ readonly at: number; readonly prefixes: number }>;
  readonly sites: Sites;
  /** The extension's service worker (re-resolved after restart()). */
  readonly sw: Worker;
  /** The fake native host, when started with `nativeHost: true`. */
  readonly native: FakeNativeHost | null;
  /** Opens popup.html in a new tab; `forPage` (a site tab) is made the active tab first. */
  openPopup(forPage?: Page): Promise<Page>;
  /** Opens the setup tab (pages/setup.html). */
  openSetup(): Promise<Page>;
  /** Opens a synthetic site page and waits for the content script's form scan. */
  openSite(scheme: "http" | "https", host: string, path?: string): Promise<Page>;
  /** Adds a CDP virtual authenticator (ctap2/usb, UV) with the harness credentials to `page`. */
  addAuthenticator(page: Page, credentials?: readonly HarnessCredential[]): Promise<VirtualAuthenticator>;
  /**
   * The full enrolment in the setup tab. Returns the fingerprint shown. Leaves the vault unlocked.
   * `credentials` for a second enrolment (sign counters past the first one's).
   */
  enrol(credentials?: readonly HarnessCredential[]): Promise<string>;
  /** Unlocks in the popup (default MP = the harness's). Throws Error(<status text>) on failure. */
  unlock(mp?: string): Promise<void>;
  /** Locks with the popup's Lock button. */
  lock(): Promise<void>;
  /** The service worker's StateView (dev hook). */
  view(): Promise<{ state: string; username: string | null; lockReason: string | null; alert: string | null; enrolling: boolean }>;
  /** Waits until view().state === state. */
  waitForState(state: string, timeoutMs?: number): Promise<void>;
  /**
   * Waits until the extension is locked and wiped (TM-R19): state `locked`, storage.session empty,
   * no offscreen document. The state flips before the wipe finishes, so poll this, not view().
   */
  waitForWiped(timeoutMs?: number): Promise<void>;
  /** chrome.storage.session contents. */
  sessionStorage(): Promise<Record<string, unknown>>;
  /** Number of live offscreen documents. */
  offscreenCount(): Promise<number>;
  /** The live offscreen documents' ids. */
  offscreenDocs(): Promise<string[]>;
  /** What the connected offscreen document holds (dev hook), or null when none is connected. */
  offscreenProbe(): Promise<{ pending: unknown; vault: string } | null>;
  /**
   * Closes the browser (profile kept) and starts it again on the same profile. `expectedIps` switches
   * to a dev variant built with those expected server IPs (same extension ID, so the device stays);
   * `apiBase` to one built with that API base (a loopback origin, e.g. a test site's https origin as
   * "the vault server": the API is then unreachable, the device stays set up and locked).
   */
  restart(opts?: { expectedIps?: readonly string[]; apiBase?: string }): Promise<void>;
  /** Makes the API proxy drop every connection (true) or relay again (false): "server unreachable". */
  setApiDown(down: boolean): void;
  /** D72: the harness's own (Linux) device as the "other device" of the paste tests. */
  readonly peer: PastePeer;
  /** D72: WebSocket upgrades that reached the API proxy (`/v1/ws?n=…`). */
  readonly wsUpgrades: string[];
  close(): Promise<void>;
}

/** D72: the paste side of the harness's own device (`/__harness/paste/*`, ext_harness.rs). Synthetic data. */
export interface PastePeer {
  send(o: { text: string; secret?: boolean; once?: boolean; to_extension?: boolean }): Promise<string>;
  list(): Promise<Array<{ paste_id: string; one_time: boolean; pinned: boolean; secret: boolean | null; text: string | null }>>;
  take(id: string): Promise<string | null>;
}

/** The bits of `chrome.*` the helpers evaluate in the worker (the e2e tsconfig has no chrome types). */
export interface ChromeLike {
  readonly chrome: {
    readonly storage: { readonly session: { get(keys: null): Promise<Record<string, unknown>> }; readonly local: { get(keys: null): Promise<Record<string, unknown>> } };
    readonly runtime: { getContexts(filter: { contextTypes: string[] }): Promise<unknown[]> };
  };
}

function findHarnessBinary(): string {
  const env = process.env["PVAULT_EXT_HARNESS"];
  const candidates = [
    env,
    process.env["CARGO_TARGET_DIR"] ? join(process.env["CARGO_TARGET_DIR"], "debug/examples/ext-harness") : undefined,
    join(REPO_ROOT, "target/debug/examples/ext-harness"),
  ].filter((x): x is string => typeof x === "string" && x !== "");
  const found = candidates.find((c) => existsSync(c));
  if (!found) {
    throw new Error(
      `ext-harness binary not found (tried ${candidates.join(", ")}); build it with ` +
        "`cargo build -p pvault-native --example ext-harness --features transport --locked` or set PVAULT_EXT_HARNESS",
    );
  }
  return found;
}

const b64urlToStd = (s: string): string => Buffer.from(s, "base64url").toString("base64");

/** Builds a dev variant into a fresh dir (the harness API base unless `apiBase`), WASM copied from dist/dev. */
function buildVariant(dir: string, expectedIps: readonly string[] | undefined, apiBase?: string, wsPermission = true): string {
  execFileSync(process.execPath, [join(EXT_ROOT, "build.mjs"), "dev"], {
    cwd: EXT_ROOT,
    stdio: ["ignore", "ignore", "inherit"],
    env: {
      ...process.env,
      PVAULT_API_BASE: apiBase ?? `http://127.0.0.1:${API_PORT}`,
      PVAULT_DIST_DIR: dir,
      // An empty list builds the unpinned variant (no `ip` check, api.md §21.3).
      PVAULT_EXPECTED_IPS: expectedIps === undefined ? "" : expectedIps.length === 0 ? "none" : expectedIps.join(","),
      PVAULT_WS_PERMISSION: wsPermission ? "" : "0",
    },
  });
  cpSync(join(EXTENSION_DIR, "wasm"), join(dir, "wasm"), { recursive: true });
  return dir;
}

async function swOf(context: BrowserContext): Promise<Worker> {
  return (
    context.serviceWorkers().find((w) => w.url().startsWith(EXTENSION_ORIGIN)) ??
    (await context.waitForEvent("serviceworker", { timeout: 15_000 }))
  );
}

/**
 * Waits until the worker's script has run to its end (its message listeners are registered) and its
 * start-up is through. Playwright reports a service worker as soon as it exists, which is before
 * that: a popup opened in that gap sends `state.get` to a worker that isn't listening yet and gets
 * no answer. In a browser the worker starts with the browser (or with the installation), long before
 * anybody can click the toolbar button; a test opens the popup in the same millisecond. The gap is
 * widest after `restart()` with another build, where the extension is registered anew, on a
 * machine with few cores.
 */
async function workerStarted(sw: Worker): Promise<void> {
  const until = Date.now() + 15_000;
  for (;;) {
    const up = await sw.evaluate(async () => {
      const d = (globalThis as unknown as Record<string, Record<string, () => unknown> | undefined>)["__pvaultDebug"];
      if (!d) return false;
      await d["ready"]!();
      return true;
    });
    if (up) return;
    if (Date.now() > until) throw new Error("the extension's service worker did not finish starting");
    await new Promise((r) => setTimeout(r, 50));
  }
}

export async function startVault(opts: StartVaultOptions = {}): Promise<Vault> {
  const work = mkdtempSync(join(tmpdir(), "pvault-vault-"));
  const profile = join(work, "profile");
  const cleanup: Array<() => Promise<void> | void> = [() => rmSync(work, { recursive: true, force: true })];
  const undo = async (): Promise<void> => {
    for (const f of cleanup.splice(0).reverse()) await f();
  };
  try {
    const sites = await startSites(opts.hosts ?? DEFAULT_HOSTS, {
      "/login": html(LOGIN_PAGE),
      "/plain": html("<p>no form</p>"),
      ...opts.routes,
    });
    cleanup.push(() => sites.close());

    let seedPath: string;
    if (typeof opts.seed === "string") seedPath = opts.seed;
    else {
      seedPath = join(work, "seed.json");
      writeFileSync(seedPath, JSON.stringify((opts.seed ?? defaultSeed)(sites)), { mode: 0o600 });
    }
    // The harness on any free port; a recording proxy on API_PORT (the dev build's API base) in front.
    const harness = await startHarness({ binary: findHarnessBinary(), port: 0, seed: seedPath });
    cleanup.push(() => harness.stop());
    const upstream = new URL(harness.state.api_base);
    const apiRequests: ApiRequest[] = [];
    const hibpRequests: Array<{ at: number; prefixes: number }> = [];
    let apiDown = false;
    const proxy = createHttpServer((req, res) => {
      apiRequests.push({ method: req.method ?? "", path: req.url ?? "" });
      // setApiDown(true): the server "isn't answering" (connection dropped, no response).
      if (apiDown) {
        req.socket.destroy();
        return;
      }
      // Phase 6: the standalone HIBP check (hibp-pacer.ts) runs after every unlock. Answered here with
      // empty ranges, so no e2e run reaches the real HIBP through the harness's default upstream.
      if (req.method === "POST" && req.url === "/v1/hibp/ranges") {
        const chunks: Buffer[] = [];
        req.on("data", (c: Buffer) => chunks.push(c));
        req.on("end", () => {
          let prefixes: string[] = [];
          try {
            const b = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { prefixes?: unknown };
            if (Array.isArray(b.prefixes)) prefixes = b.prefixes.filter((x): x is string => typeof x === "string");
          } catch {
            // answered with no ranges: the client calls that incomplete
          }
          hibpRequests.push({ at: Date.now(), prefixes: prefixes.length });
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ ranges: Object.fromEntries(prefixes.map((p) => [p, ""])) }));
        });
        return;
      }
      const up = httpRequest(
        { host: upstream.hostname, port: upstream.port, method: req.method, path: req.url, headers: req.headers },
        (r) => {
          res.writeHead(r.statusCode ?? 502, r.headers);
          r.pipe(res);
        },
      );
      up.on("error", () => {
        res.writeHead(502);
        res.end();
      });
      req.pipe(up);
    });
    // D72: the paste socket (`GET /v1/ws`, an HTTP/1.1 upgrade) is relayed as raw bytes after the
    // upstream's 101.
    const wsUpgrades: string[] = [];
    proxy.on("upgrade", (req, socket, head) => {
      apiRequests.push({ method: req.method ?? "", path: req.url ?? "" });
      wsUpgrades.push(req.url ?? "");
      if (apiDown) {
        socket.destroy();
        return;
      }
      const up = httpRequest({ host: upstream.hostname, port: upstream.port, method: req.method, path: req.url, headers: req.headers });
      up.on("upgrade", (res, upSocket, upHead) => {
        const lines = [`HTTP/1.1 ${res.statusCode ?? 101} ${res.statusMessage ?? "Switching Protocols"}`];
        for (let i = 0; i < res.rawHeaders.length; i += 2) lines.push(`${res.rawHeaders[i]}: ${res.rawHeaders[i + 1]}`);
        socket.write(lines.join("\r\n") + "\r\n\r\n");
        if (upHead.length) socket.write(upHead);
        if (head.length) upSocket.write(head);
        upSocket.pipe(socket);
        socket.pipe(upSocket);
        const end = (): void => {
          upSocket.destroy();
          socket.destroy();
        };
        upSocket.on("error", end);
        socket.on("error", end);
        upSocket.on("close", end);
        socket.on("close", end);
      });
      up.on("response", (res) => {
        // Refused before the upgrade (403, 429, …): relay the answer and close.
        socket.write(`HTTP/1.1 ${res.statusCode ?? 502} ${res.statusMessage ?? ""}\r\nconnection: close\r\n\r\n`);
        socket.destroy();
      });
      up.on("error", () => socket.destroy());
      up.end();
    });
    await new Promise<void>((resolve, reject) => {
      proxy.once("error", reject);
      proxy.listen(API_PORT, "127.0.0.1", () => resolve());
    });
    cleanup.push(() => new Promise<void>((r) => proxy.close(() => r())));

    const native = opts.nativeHost || opts.nativeDaemon ? await installFakeNativeHost(profile, join(work, "native"), opts.nativeDaemon ?? null) : null;
    if (native) cleanup.push(() => native.close());

    let variants = 0;
    const extensionDirFor = (ips: readonly string[] | undefined, apiBase?: string, ws = true): string =>
      ips || apiBase || !ws ? buildVariant(join(work, `ext-${variants++}`), ips, apiBase, ws) : EXTENSION_DIR;
    let launchOpts = { hostRules: sites.hostRules, userDataDir: profile, extensionDir: extensionDirFor(opts.expectedIps, undefined, opts.wsPermission !== false) };
    let ext = await launch(launchOpts);
    cleanup.push(() => ext.close());
    let sw = ext.sw;
    await workerStarted(sw);

    const debug = async <T>(fn: string): Promise<T> =>
      (await sw.evaluate(
        async (f) => {
          const d = (globalThis as unknown as Record<string, Record<string, () => unknown>>)["__pvaultDebug"]!;
          await d["ready"]!();
          return d[f]!();
        },
        fn,
      )) as T;

    const v: Vault = {
      get context() {
        return ext.context;
      },
      extId: EXTENSION_ID,
      harness,
      apiRequests,
      hibpRequests,
      sites,
      get sw() {
        return sw;
      },
      native,

      async openPopup(forPage) {
        const page = await ext.context.newPage();
        if (forPage) await forPage.bringToFront();
        await page.goto(`${EXTENSION_ORIGIN}/popup.html`);
        try {
          await page.locator("main[data-state], form[data-state]").first().waitFor({ state: "visible", timeout: 15_000 });
        } catch (e) {
          // What the popup shows instead, for the test log (synthetic data only).
          const shown = await page.locator("body").innerText({ timeout: 2_000 }).catch(() => "(unreadable)");
          throw new Error(`the popup drew no screen; it shows: ${JSON.stringify(shown.slice(0, 300))}`, { cause: e });
        }
        return page;
      },

      async openSetup() {
        const page = await ext.context.newPage();
        await page.goto(`${EXTENSION_ORIGIN}/pages/setup.html`);
        await page.locator("h1").first().waitFor({ state: "visible", timeout: 15_000 });
        return page;
      },

      async openSite(scheme, host, path = "/login") {
        const page = await ext.context.newPage();
        await page.goto(sites.url(scheme, host, path));
        await page.waitForFunction(() => document.documentElement.dataset["pvaultLoginForms"] !== undefined, undefined, { timeout: 10_000 });
        return page;
      },

      async addAuthenticator(page, credentials = harness.state.credentials) {
        const cdp = await ext.context.newCDPSession(page);
        await cdp.send("WebAuthn.enable", { enableUI: false });
        const { authenticatorId } = await cdp.send("WebAuthn.addVirtualAuthenticator", {
          options: {
            protocol: "ctap2",
            transport: "usb",
            hasResidentKey: false,
            hasUserVerification: true,
            isUserVerified: true,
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
              signCount: c.sign_count,
            },
          });
        }
        return { cdp, authenticatorId };
      },

      async enrol(credentials) {
        const page = await v.openSetup();
        await page.getByTestId("username").fill(harness.state.username);
        await page.getByTestId("device-name").fill("E2E Chromium");
        await page.getByTestId("mp").fill(harness.mp());
        await page.getByTestId("continue").click();
        const fp = page.getByTestId("fingerprint");
        const failed = page.getByTestId("setup-error");
        await Promise.race([fp.waitFor({ state: "visible", timeout: 120_000 }), failed.waitFor({ state: "visible", timeout: 120_000 })]);
        if (await failed.isVisible()) throw new Error(`enrol.begin failed: ${await failed.textContent()}`);
        const fingerprint = (await fp.textContent()) ?? "";
        if (!/^[0-9a-f]{4}( [0-9a-f]{4}){3}$/.test(fingerprint)) throw new Error(`unexpected fingerprint format: ${fingerprint}`);
        const auth = await v.addAuthenticator(page, credentials);
        await page.getByTestId("use-key").click();
        const done = page.getByTestId("setup-done");
        await Promise.race([done.waitFor({ state: "visible", timeout: 120_000 }), failed.waitFor({ state: "visible", timeout: 120_000 })]);
        if (!(await done.isVisible())) throw new Error(`enrolment failed: ${await failed.textContent()}`);
        await auth.cdp.detach().catch(() => undefined);
        await page.close();
        return fingerprint;
      },

      async unlock(mp) {
        const page = await v.openPopup();
        try {
          await page.getByTestId("mp").fill(mp ?? harness.mp());
          await page.getByTestId("unlock").click();
          const okSel = page.locator('main[data-state="unlocked"]');
          const bad = page.locator('[data-testid="unlock-error"], [data-testid="problem"]').first();
          await Promise.race([okSel.waitFor({ state: "visible", timeout: 120_000 }), bad.waitFor({ state: "visible", timeout: 120_000 })]);
          if (!(await okSel.isVisible())) throw new Error((await bad.textContent()) ?? "unlock failed");
        } finally {
          await page.close();
        }
      },

      async lock() {
        const page = await v.openPopup();
        try {
          await page.getByTestId("lock").click();
          await page.locator('form[data-state="locked"]').waitFor({ state: "visible", timeout: 15_000 });
        } finally {
          await page.close();
        }
      },

      view: () => debug("view"),
      setApiDown(down) {
        apiDown = down;
      },
      wsUpgrades,
      peer: {
        async send(o) {
          const r = await fetch(`${harness.state.api_base}/__harness/paste/send`, { method: "POST", body: JSON.stringify(o), headers: { "content-type": "application/json" } });
          if (!r.ok) throw new Error(`peer send: ${r.status} ${await r.text()}`);
          return ((await r.json()) as { paste_id: string }).paste_id;
        },
        async list() {
          const r = await fetch(`${harness.state.api_base}/__harness/paste/list`);
          if (!r.ok) throw new Error(`peer list: ${r.status} ${await r.text()}`);
          return ((await r.json()) as { entries: Awaited<ReturnType<PastePeer["list"]>> }).entries;
        },
        async take(id) {
          const r = await fetch(`${harness.state.api_base}/__harness/paste/take/${id}`, { method: "POST" });
          if (!r.ok) throw new Error(`peer take: ${r.status} ${await r.text()}`);
          return ((await r.json()) as { text: string | null }).text;
        },
      },

      async waitForState(state, timeoutMs = 15_000) {
        const deadline = Date.now() + timeoutMs;
        for (;;) {
          const s = (await v.view()).state;
          if (s === state) return;
          if (Date.now() > deadline) throw new Error(`state ${s}, expected ${state}`);
          await new Promise((r) => setTimeout(r, 200));
        }
      },

      async waitForWiped(timeoutMs = 15_000) {
        const deadline = Date.now() + timeoutMs;
        for (;;) {
          const [view, session, offscreen] = await Promise.all([v.view(), v.sessionStorage(), v.offscreenCount()]);
          // C3 as amended (F1, orchestrator 2026-11-19): no document holds keys, a session or a pending
          // save; a fresh keyless one may be up for the classifier only.
          let keyless = false;
          if (offscreen === 1) {
            const p = await v.offscreenProbe().catch(() => null);
            keyless = p !== null && p.pending === 0 && p.vault === "locked";
          }
          if (view.state === "locked" && Object.keys(session).length === 0 && (offscreen === 0 || keyless)) return;
          if (Date.now() > deadline) {
            throw new Error(`not wiped: state ${view.state}, storage.session keys ${Object.keys(session).join(",")}, offscreen ${offscreen}`);
          }
          await new Promise((r) => setTimeout(r, 100));
        }
      },

      sessionStorage: () => sw.evaluate(() => (globalThis as unknown as ChromeLike).chrome.storage.session.get(null)),

      offscreenCount: () =>
        sw.evaluate(async () => (await (globalThis as unknown as ChromeLike).chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] })).length),

      offscreenDocs: () =>
        sw.evaluate(async () =>
          ((await (globalThis as unknown as ChromeLike).chrome.runtime.getContexts({ contextTypes: ["OFFSCREEN_DOCUMENT"] })) as Array<{ documentId?: string }>).map((c) => c.documentId ?? ""),
        ),

      offscreenProbe: () => debug<{ pending: unknown; vault: string } | null>("offscreenProbe"),

      async restart(o) {
        await ext.context.close();
        if (o?.expectedIps || o?.apiBase) {
          launchOpts = { ...launchOpts, extensionDir: extensionDirFor(o.expectedIps, o.apiBase) };
          // Chromium keeps the registered service worker of an extension whose version didn't change
          // and would run the old background.js; drop the registrations (storage.local stays).
          rmSync(join(profile, "Default", "Service Worker"), { recursive: true, force: true });
        }
        ext = await launch(launchOpts);
        sw = await swOf(ext.context);
        await workerStarted(sw);
      },

      close: undo,
    };
    return v;
  } catch (e) {
    await undo();
    throw e;
  }
}
