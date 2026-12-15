// Build configuration (BRIEF-P4 "Build configurations"): chosen at build time by esbuild `define`
// (build.mjs), never at run time. Pure modules take a `BuildConfig` argument instead of importing
// `BUILD`, so the unit tests can run them without esbuild.

export interface BuildConfig {
  /** `prod` or `dev` (local development and e2e). */
  readonly name: "prod" | "dev";
  /** API origin, no trailing slash: `https://vault.example.com` in prod. */
  readonly apiBase: string;
  /** Server IPs the API may answer from (api.md §2, server identity); empty when not pinned. */
  readonly expectedIps: readonly string[];
  /** Whether the server's address is pinned (api.md §21.3). `false`: the deployment profile has no
   *  server address (PVAULT_ROUTE_CHECK=none), so there is no `ip` response check and the extension
   *  relies on DNS + Web PKI; the popup says so. */
  readonly pinned: boolean;
  /** This build's version, sent as `Pvault-Client: extension/<version>` (api.md §1.4). */
  readonly version: string;
  /** The pinned extension ID the manifest `key` gives. */
  readonly extensionId: string;
}

declare const __PVAULT_BUILD__: BuildConfig;

/** The configuration this bundle was built with. */
export const BUILD: BuildConfig = __PVAULT_BUILD__;

/** The `Pvault-Client` header value (api.md §1.4). */
export function clientHeader(c: BuildConfig): string {
  return `extension/${c.version}`;
}
