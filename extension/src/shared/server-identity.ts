// The popup's server-identity line (api.md §21.3): a build pinned to the server's address checks every
// response's `ip` against it; without a pin the extension relies on DNS + Web PKI and says so. Pure.

import { canonicalIp } from "../background/ip-check.js";
import type { BuildConfig } from "./config.js";

/** One sentence for the popup's settings area. */
export function serverIdentityText(c: Pick<BuildConfig, "apiBase" | "pinned">): string {
  const host = new URL(c.apiBase).host;
  return c.pinned
    ? `Server ${host}, checked against its pinned address.`
    : `Server ${host}, checked by its HTTPS certificate only (DNS + Web PKI): no pinned address in this build.`;
}

/**
 * Whether the bundle's pin (build.mjs, from the deployment profile) is the WASM core's (build.rs, the
 * same profile): pinned or not, and the same addresses. A prod build whose two halves disagree came
 * from two profiles and is refused (the offscreen document loads no WASM).
 */
export function pinMatches(c: Pick<BuildConfig, "expectedIps" | "pinned">, wasm: { serverPinned(): boolean; serverAddresses(): string[] }): boolean {
  if (wasm.serverPinned() !== c.pinned) return false;
  const norm = (ips: readonly string[]): string[] => ips.map((ip) => canonicalIp(ip) ?? `bad:${ip}`).sort();
  return JSON.stringify(norm(c.expectedIps)) === JSON.stringify(norm(wasm.serverAddresses()));
}
