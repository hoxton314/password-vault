// The vault server's own origin (lead decision, 2026-11-18): WebAuthn there is never intercepted. Pure
// (takes the BuildConfig), so the unit tests can run it without esbuild's define.

import type { BuildConfig } from "./config.js";

/**
 * The vault server's own origin (the API base's), or null if it doesn't parse. WebAuthn on this origin
 * is never intercepted: the page gets the browser's own (lead, 2026-11-18; the web viewer's security
 * key, D5a), and the vault never serves or stores passkeys for its own server.
 */
export function serverOrigin(c: BuildConfig): string | null {
  try {
    const o = new URL(c.apiBase).origin;
    return o === "null" ? null : o;
  } catch {
    return null;
  }
}

/**
 * Whether `origin` is the vault server's own (`serverOrigin`). The one decision both content bundles
 * make at document_start (the MAIN-world shim and the isolated bridge), so they can't diverge (review
 * PKS-3).
 */
export function isServerOrigin(c: BuildConfig, origin: string): boolean {
  const s = serverOrigin(c);
  return s !== null && origin === s;
}
