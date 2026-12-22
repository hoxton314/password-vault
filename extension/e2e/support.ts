// Launching Chromium with the dev extension loaded, for the e2e tests.

import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type BrowserContext, type Locator, type Page, type Worker, chromium } from "playwright-core";

function idFromEnv(name: string): string {
  const id = process.env[name] ?? "";
  if (!/^[a-p]{32}$/.test(id)) throw new Error(`${name} is not set to an extension id: run the e2e tests through e2e/run.mjs (npm run test:e2e)`);
  return id;
}

/**
 * The dev build's own extension ID (review P4B-8): the e2e tests load the dev build, and the
 * harness's server allows exactly this origin. The prod ID is never used by a dev build. Both are
 * derived from the public key files by run.mjs (scripts/lib/extension-keys.mjs: the profile's
 * PVAULT_EXTENSION_KEYS, default keys/), the source build.mjs takes the manifest `key` from.
 */
export const EXTENSION_ID = idFromEnv("PVAULT_E2E_EXTENSION_ID");
export const PROD_EXTENSION_ID = idFromEnv("PVAULT_E2E_PROD_EXTENSION_ID");
export const EXTENSION_ORIGIN = `chrome-extension://${EXTENSION_ID}`;
/** Compiled to build/e2e/e2e/; the extension is in dist/dev/. */
export const EXTENSION_DIR = fileURLToPath(new URL("../../../dist/dev/", import.meta.url));
export const API_PORT = Number(process.env["PVAULT_E2E_API_PORT"] ?? "18443");

export interface Launched {
  readonly context: BrowserContext;
  /** The extension's service worker. */
  readonly sw: Worker;
  close(): Promise<void>;
}

export interface LaunchOptions {
  /** `--host-resolver-rules` entries, e.g. "MAP login.test 127.0.0.1". */
  readonly hostRules?: readonly string[];
  /** Profile dir to use (kept on close); default a fresh temp dir removed on close. */
  readonly userDataDir?: string;
  /** Unpacked extension to load; default dist/dev. */
  readonly extensionDir?: string;
}

export async function launch(opts: LaunchOptions = {}): Promise<Launched> {
  const userDataDir = opts.userDataDir ?? mkdtempSync(join(tmpdir(), "pvault-e2e-"));
  const extDir = opts.extensionDir ?? EXTENSION_DIR;
  const executablePath = process.env["PVAULT_CHROMIUM"];
  const args = [`--disable-extensions-except=${extDir}`, `--load-extension=${extDir}`, "--no-first-run", "--no-default-browser-check"];
  // The sites' certificates are self-signed. Playwright's `ignoreHTTPSErrors` (below) is set per page,
  // once Playwright has attached to it; a tab the extension opens itself starts loading before that, and
  // on a busy machine lost the race: `chrome-error://chromewebdata/`, with no failed request reported
  // (the rotation_open flake). The browser-wide switch has no such gap.
  args.push("--ignore-certificate-errors");
  if (executablePath) {
    // A system Chromium in a container (CI): small /dev/shm, no GPU. Playwright adds the rest of its
    // usual flags (headless=new, no-sandbox when root, …) for any executable.
    args.push("--disable-dev-shm-usage", "--disable-gpu");
  }
  if (opts.hostRules?.length) args.push(`--host-resolver-rules=${opts.hostRules.join(",")}`);
  const context = await chromium.launchPersistentContext(userDataDir, {
    // Playwright's own Chromium: channel "chromium" = the full browser in new headless mode (the
    // headless shell can't load extensions). PVAULT_CHROMIUM: a system Chromium (CI).
    ...(executablePath ? { executablePath } : { channel: "chromium" }),
    headless: process.env["PVAULT_HEADED"] !== "1",
    args,
    ignoreHTTPSErrors: true,
  });
  const sw = context.serviceWorkers().find((w) => w.url().startsWith("chrome-extension://")) ?? (await context.waitForEvent("serviceworker", { timeout: 15_000 }));
  return {
    context,
    sw,
    async close() {
      await context.close();
      if (opts.userDataDir === undefined) rmSync(userDataDir, { recursive: true, force: true });
    },
  };
}

/** The extension ID from a service worker URL. */
export function extensionIdOf(sw: Worker): string {
  return new URL(sw.url()).host;
}

/**
 * Clicks a button whose answer closes its own window (the passkey window's Cancel, or a confirm that
 * succeeds). The click lands, the window answers and calls `window.close()` (and the worker closes it
 * too), and that can happen while Playwright's click is still finishing its own steps, which then
 * fails with "Target page, context or browser has been closed" although the click did its job. A click
 * that fails for any other reason, or fails while the window stays open, still fails the test.
 * Callers check the outcome on the page, not here.
 */
export async function clickClosing(w: Page, button: Locator): Promise<void> {
  try {
    await button.click();
  } catch (e) {
    if (!/has been closed/.test(String(e))) throw e;
    if (!w.isClosed()) await w.waitForEvent("close", { timeout: 2_000 }).catch(() => undefined);
    if (!w.isClosed()) throw e;
  }
}

/** `clickClosing`, then waits until the window is gone (for a click that always ends the window). */
export async function clickAndWaitClose(w: Page, button: Locator, timeout = 10_000): Promise<void> {
  const closed = w.isClosed() ? Promise.resolve() : w.waitForEvent("close", { timeout }).then(() => undefined);
  await clickClosing(w, button);
  await closed;
}
