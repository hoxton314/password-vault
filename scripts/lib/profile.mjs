// The deployment profile for the JavaScript builds (the Node side of crates/pvault-core/build.rs and
// src/policy/network.rs, same sources in the same order and the same rules): PVAULT_SERVER_HOST /
// PVAULT_SERVER_IPV4 / PVAULT_SERVER_IPV6 / PVAULT_ROUTE_CHECK from the environment, else the file
// named by PVAULT_PROFILE, else deploy/profile.env at the repo root, else the placeholder profile. The
// host is required; each address is optional (api.md §21.3): with neither, the clients use DNS + Web
// PKI only and PVAULT_ROUTE_CHECK=none must confirm it. See deploy/profile.env.example and
// docs/SELF-HOSTING.md.
import { existsSync, readFileSync } from "node:fs";
import { isIPv4, isIPv6 } from "node:net";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..", "..");
const KEYS = ["PVAULT_SERVER_HOST", "PVAULT_SERVER_IPV4", "PVAULT_SERVER_IPV6"];
const ROUTE_CHECK_KEY = "PVAULT_ROUTE_CHECK";
export const PLACEHOLDER = { host: "vault.example.com", ipv4: "100.64.0.10", ipv6: "fd7a:115c:a1e0::a" };
const PLACEHOLDER_APP_ID = "org.example.pvault";

function parse(text) {
  const out = {};
  for (const line of text.split("\n")) {
    const m = line.match(/^\s*([A-Z0-9_]+)=(\S*)\s*$/);
    if (m && m[2] !== "") out[m[1]] = m[2];
  }
  return out;
}

/** `tailscale`, `none` or `vpn:<interface>` (network.rs `parse_route_check`). */
export function parseRouteCheck(v) {
  if (v === "tailscale" || v === "none") return v;
  if (v.startsWith("vpn:")) {
    const iface = v.slice(4);
    if (iface.length >= 1 && iface.length <= 15 && iface !== "." && iface !== ".." && /^[A-Za-z0-9_.-]+$/.test(iface)) return v;
    throw new Error(`${ROUTE_CHECK_KEY}: vpn:<interface>: 1-15 characters of letters, digits, '_', '-', '.'`);
  }
  throw new Error(`${ROUTE_CHECK_KEY}: expected tailscale, vpn:<interface> or none`);
}

function v4Octets(a) {
  return a.split(".").map(Number);
}

/** The eight 16-bit groups of a valid IPv6 address (an embedded IPv4 tail counts as two). */
function v6Groups(a) {
  const tail = a.match(/(\d+\.\d+\.\d+\.\d+)$/);
  let s = a;
  if (tail) {
    const o = v4Octets(tail[1]);
    s = a.slice(0, -tail[1].length) + `${((o[0] << 8) | o[1]).toString(16)}:${((o[2] << 8) | o[3]).toString(16)}`;
  }
  const [l, r] = s.includes("::") ? s.split("::") : [s, null];
  const left = l ? l.split(":") : [];
  const right = r ? r.split(":") : [];
  const fill = r === null ? [] : Array(8 - left.length - right.length).fill("0");
  return [...left, ...fill, ...right].map((g) => parseInt(g, 16));
}

/** Checks the addresses (each optional, `null` when absent) against the route check (default
 *  `tailscale`): network.rs `NetworkProfile::parse`. Returns `{ ipv4, ipv6, routeCheck }`. */
export function parseNetwork(ipv4, ipv6, route) {
  const routeCheck = route == null ? "tailscale" : parseRouteCheck(route.trim());
  const a4 = ipv4 == null ? null : ipv4.trim();
  const a6 = ipv6 == null ? null : ipv6.trim().toLowerCase();
  if (a4 !== null && !isIPv4(a4)) throw new Error(`PVAULT_SERVER_IPV4: not an IPv4 address: ${JSON.stringify(ipv4)}`);
  if (a6 !== null && !isIPv6(a6)) throw new Error(`PVAULT_SERVER_IPV6: not an IPv6 address: ${JSON.stringify(ipv6)}`);
  if (a4 === null && a6 === null && routeCheck !== "none") {
    throw new Error(
      `no pinned server address (PVAULT_SERVER_IPV4/IPV6 empty): clients would use DNS + Web PKI only, where no route can be checked; set ${ROUTE_CHECK_KEY}=none to confirm (api.md §21.3)`,
    );
  }
  if (a4 !== null) {
    const o = v4Octets(a4);
    if (a4 === "0.0.0.0" || o[0] === 127 || (o[0] >= 224 && o[0] <= 239) || a4 === "255.255.255.255") {
      throw new Error(`PVAULT_SERVER_IPV4: not a unicast address: ${a4}`);
    }
    if (routeCheck === "tailscale" && !(o[0] === 100 && o[1] >= 64 && o[1] < 128)) {
      throw new Error(`PVAULT_SERVER_IPV4: not a Tailscale address (100.64.0.0/10): ${a4} (use ${ROUTE_CHECK_KEY}=vpn:<interface> for another VPN)`);
    }
  }
  if (a6 !== null) {
    const g = v6Groups(a6);
    const zeroTo = (n) => g.slice(0, n).every((x) => x === 0);
    if ((zeroTo(8)) || (zeroTo(7) && g[7] === 1) || (g[0] & 0xff00) === 0xff00) throw new Error(`PVAULT_SERVER_IPV6: not a unicast address: ${a6}`);
    if (routeCheck === "tailscale" && !(g[0] === 0xfd7a && g[1] === 0x115c && g[2] === 0xa1e0)) {
      throw new Error(`PVAULT_SERVER_IPV6: not a Tailscale address (fd7a:115c:a1e0::/48): ${a6} (use ${ROUTE_CHECK_KEY}=vpn:<interface> for another VPN)`);
    }
  }
  return { ipv4: a4, ipv6: a6, routeCheck };
}

/** Where the profile's values come from: `file` (the profile file in use, `""` when none) and
 *  `get(KEY)` (the environment variable, else the file's value, else `null`). */
function profileSource() {
  let file = process.env.PVAULT_PROFILE || "";
  if (file && !existsSync(file)) throw new Error(`PVAULT_PROFILE=${file} is not a file`);
  if (!file && existsSync(join(root, "deploy", "profile.env"))) file = join(root, "deploy", "profile.env");
  const fromFile = file ? parse(readFileSync(file, "utf8")) : {};
  return { file, get: (k) => process.env[k] || fromFile[k] || null };
}

/** One value of the deployment profile (environment, else the profile file), `null` when not set. For
 *  values that stand apart from the server pin (scripts/lib/extension-keys.mjs). */
export function profileValue(key) {
  return profileSource().get(key);
}

/** `{ host, ipv4, ipv6, pinned, routeCheck, origin, appId, placeholder, source }`; throws on a
 *  malformed profile (build.rs's rules). `ipv4` / `ipv6` are `null` when not set; `pinned` is true
 *  when at least one is (the extension's `ip` response check runs only then, api.md §21.3).
 *  `appId` (PVAULT_APP_ID: app / bundle id, native-messaging host name) defaults to
 *  org.example.pvault. */
export function loadProfile() {
  const { file, get } = profileSource();
  const appId = get("PVAULT_APP_ID") || PLACEHOLDER_APP_ID;
  if (!/^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$/.test(appId)) throw new Error(`PVAULT_APP_ID: not a reverse-DNS id: ${appId}`);
  const where = file || "(environment)";
  const hostRaw = get(KEYS[0]);
  if (hostRaw === null) {
    if (get(KEYS[1]) !== null || get(KEYS[2]) !== null || get(ROUTE_CHECK_KEY) !== null) {
      throw new Error(`deployment profile ${where}: PVAULT_SERVER_HOST is required when PVAULT_SERVER_IPV4/IPV6 or ${ROUTE_CHECK_KEY} is set`);
    }
    return { ...PLACEHOLDER, pinned: true, routeCheck: "tailscale", origin: `https://${PLACEHOLDER.host}`, appId, placeholder: true, source: "placeholder" };
  }
  let net;
  try {
    net = parseNetwork(get(KEYS[1]), get(KEYS[2]), get(ROUTE_CHECK_KEY));
  } catch (e) {
    throw new Error(`deployment profile ${where}: ${e.message}`);
  }
  const host = hostRaw.toLowerCase();
  if (!/^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(host)) {
    throw new Error(`PVAULT_SERVER_HOST: not a DNS name: ${hostRaw}`);
  }
  const pinned = net.ipv4 !== null || net.ipv6 !== null;
  const placeholder = host === PLACEHOLDER.host && net.ipv4 === PLACEHOLDER.ipv4 && net.ipv6 === PLACEHOLDER.ipv6;
  return { host, ...net, pinned, origin: `https://${host}`, appId, placeholder, source: file || "environment" };
}
