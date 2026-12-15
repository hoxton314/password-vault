// Bundles the extension for one build configuration into dist/<config>/ (BRIEF-P4 "Build
// configurations"). Called by build.sh after the WASM step; leaves dist/<config>/wasm/ alone.
//
//   node build.mjs dev|prod [--allow-placeholder]
//
// The server comes from the deployment profile (scripts/lib/profile.mjs: PVAULT_SERVER_* environment
// variables, PVAULT_PROFILE, or deploy/profile.env; docs/SELF-HOSTING.md).
// dev: API base from PVAULT_API_BASE (default http://127.0.0.1:18443; loopback only), expected IPs
// loopback, name "Password Vault (dev)", e2e hooks compiled in. prod: https://<profile host>, expected
// IPs the profile's pinned IPv4 and/or IPv6 (api.md §2, §21.3; with Tailscale the IPv6 is the one node
// sharing never renumbers). A profile without a pinned address (PVAULT_ROUTE_CHECK=none) builds an
// unpinned extension: no `ip` response check, DNS + Web PKI only, and the popup says so (api.md §21.3).
// prod refuses the placeholder profile unless --allow-placeholder (CI test builds).
//
// Reproducible (TM-R43): no timestamps, no source maps, no absolute paths in the output; the same
// sources and versions give byte-identical files.

import { cpSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { loadExtensionKeys } from "../scripts/lib/extension-keys.mjs";
import { loadProfile } from "../scripts/lib/profile.mjs";

const here = import.meta.dirname;
const root = resolve(here, "..");
// Each config has its own key and ID (review P4B-8): the server's `extension_origin`, the native host's
// `allowed_origins` and the Edge policy exception name the prod ID only, so a dev build (loopback API,
// e2e hooks) can never enrol on the real server or talk to the real daemon. The dev key pair is a
// throwaway (private half outside the repo, not needed for unpacked loading).
// The two public keys come from the deployment profile's PVAULT_EXTENSION_KEYS directory, default
// keys/ here; each ID is derived from its key, nothing names an ID (scripts/lib/extension-keys.mjs).
const name = process.argv[2];
const allowPlaceholder = process.argv.slice(3).includes("--allow-placeholder");
if ((name !== "dev" && name !== "prod") || process.argv.slice(3).some((a) => a !== "--allow-placeholder")) {
  console.error("usage: node build.mjs dev|prod [--allow-placeholder]");
  process.exit(2);
}
const profile = loadProfile();
if (profile.placeholder) {
  const msg = `no deployment profile: this build is pinned to the PLACEHOLDER server ${profile.host} and can reach no real server (deploy/profile.env, PVAULT_PROFILE; docs/SELF-HOSTING.md)`;
  if (name === "prod" && !allowPlaceholder) {
    console.error(`build.mjs prod: ${msg}. Refusing; pass --allow-placeholder for a test build.`);
    process.exit(1);
  }
  console.error(`WARNING: ${msg}`);
}
const PROD_API = profile.origin;

function fail(msg) {
  console.error(`build.mjs ${msg}`);
  process.exit(1);
}

function workspaceVersion() {
  const toml = readFileSync(join(root, "Cargo.toml"), "utf8");
  const section = toml.split(/^\[workspace\.package\]$/m)[1] ?? "";
  const m = section.match(/^version\s*=\s*"(\d+\.\d+\.\d+)"/m);
  if (!m) throw new Error("workspace.package.version not found in Cargo.toml");
  return m[1];
}

/** Both configs' keys and IDs; this build uses `KEYS[name]` (`key` is the manifest `key`, `id` the
 *  extension ID Chromium derives from it). */
let KEYS;
try {
  KEYS = loadExtensionKeys();
} catch (e) {
  fail(e instanceof Error ? e.message : String(e));
}

function devApiBase() {
  const raw = process.env.PVAULT_API_BASE ?? "http://127.0.0.1:18443";
  const u = new URL(raw);
  // `*.localhost` is loopback too (RFC 6761; Chromium never resolves it elsewhere): the e2e tests use
  // `https://vault.localhost:<port>` as a stand-in vault server origin (e2e/passkey-server.test.ts).
  const loopback = ["127.0.0.1", "localhost", "[::1]"].includes(u.hostname) || /^[a-z0-9-]+\.localhost$/.test(u.hostname);
  if (!loopback || !["http:", "https:"].includes(u.protocol)) {
    throw new Error(`PVAULT_API_BASE must be a loopback http(s) origin for dev builds, got ${raw}`);
  }
  return u.origin;
}

/** dev only: PVAULT_EXPECTED_IPS (comma-separated IP literals) replaces the loopback list, so the e2e
 *  tests can build a variant whose expected server IP doesn't match (server-IP check, api.md §2);
 *  `none` builds an unpinned variant (no `ip` check, api.md §21.3). */
function devExpectedIps() {
  const raw = process.env.PVAULT_EXPECTED_IPS;
  if (raw === undefined || raw === "") return ["127.0.0.1", "::1"];
  if (raw === "none") return [];
  const ips = raw.split(",").map((s) => s.trim());
  if (ips.some((ip) => !/^[0-9a-f.:]{2,45}$/i.test(ip))) throw new Error(`PVAULT_EXPECTED_IPS: not IP literals: ${raw}`);
  return ips;
}

const version = workspaceVersion();
const config =
  name === "prod"
    ? { name, apiBase: PROD_API, expectedIps: [profile.ipv4, profile.ipv6].filter((ip) => ip !== null), version, extensionId: KEYS.prod.id }
    : { name, apiBase: devApiBase(), expectedIps: devExpectedIps(), version, extensionId: KEYS.dev.id };
// The `ip` response check runs only with a pin (api.md §21.3): no expected address, no check.
config.pinned = config.expectedIps.length > 0;

// D72 (api.md §18.6; orchestrator 2026-11-23): the API host's WebSocket origin too. Chromium reports
// the paste socket's handshake to `webRequest` (and so its server IP, which is checked before the
// token is sent) only with a host permission for that origin.
const wsPattern = `${new URL(config.apiBase).protocol.replace(/^http/, "ws")}//${new URL(config.apiBase).hostname}/*`;
const hostPermissions =
  name === "prod"
    ? [`${PROD_API}/*`, `wss://${profile.host}/*`]
    : // dev keeps the profile host: an extension page can only claim the RP ID of a host it has permission for.
      [`${PROD_API}/*`, "http://127.0.0.1/*", "http://localhost/*"];

// dev: the dev API's socket origin, except in the e2e variant PVAULT_WS_PERMISSION=0, which leaves it
// out to cover the polling fallback (no handshake IP → `unseen` → `GET /v1/pastes` every 15 s).
if (name === "dev" && process.env.PVAULT_WS_PERMISSION !== "0" && !hostPermissions.includes(wsPattern)) hostPermissions.push(wsPattern);

// dev only: PVAULT_DIST_DIR builds into another directory (e2e build variants); prod always dist/prod.
const out = name === "dev" && process.env.PVAULT_DIST_DIR ? resolve(process.env.PVAULT_DIST_DIR) : join(here, "dist", name);
mkdirSync(out, { recursive: true });
for (const entry of readdirSync(out)) if (entry !== "wasm") rmSync(join(out, entry), { recursive: true, force: true });

// prod: the bundle's pin (this file, from scripts/lib/profile.mjs) must be the one the WASM was compiled
// with (pvault-core's build.rs + network.rs, the same profile). The offscreen document refuses a
// mismatch at load (`build_mismatch`); a drift between the two parsers fails here, at build time. The
// comparison is server-identity.ts's own `pinMatches` (bundled for node), so both checks agree.
if (name === "prod") await checkWasmPin(join(out, "wasm"));

async function checkWasmPin(wasmDir) {
  const glue = join(wasmDir, "pvault_wasm.js");
  const bytes = join(wasmDir, "pvault_wasm_bg.wasm");
  let wasm;
  try {
    wasm = await import(pathToFileURL(glue).href);
    wasm.initSync({ module: readFileSync(bytes) });
  } catch (e) {
    fail(`prod: can't load the WASM in ${relative(here, wasmDir)} to check its server pin (${e instanceof Error ? e.message : e})`);
  }
  const bundled = await build({ entryPoints: [join(here, "src/shared/server-identity.ts")], bundle: true, format: "esm", platform: "neutral", write: false, logLevel: "silent" });
  const { pinMatches } = await import(`data:text/javascript;base64,${Buffer.from(bundled.outputFiles[0].text).toString("base64")}`);
  if (!pinMatches(config, wasm)) {
    fail(
      `prod: the WASM's server pin (pinned=${wasm.serverPinned()}, [${wasm.serverAddresses().join(", ")}]) differs from the bundle's ` +
        `(pinned=${config.pinned}, [${config.expectedIps.join(", ")}]): scripts/lib/profile.mjs and pvault-core's build.rs read the profile differently`,
    );
  }
}

const common = {
  bundle: true,
  platform: "browser",
  target: ["chrome122"],
  charset: "utf8",
  legalComments: "none",
  sourcemap: false,
  minifySyntax: true,
  treeShaking: true,
  logLevel: "warning",
  define: {
    __PVAULT_BUILD__: JSON.stringify(config),
    __PVAULT_DEV__: JSON.stringify(name === "dev"),
    __PVAULT_NATIVE_HOST__: JSON.stringify(profile.appId),
  },
};

const entries = [
  { in: "src/background/index.ts", out: "background.js", format: "esm" },
  { in: "src/offscreen/index.ts", out: "offscreen.js", format: "esm" },
  { in: "src/popup/index.ts", out: "popup.js", format: "esm" },
  { in: "src/pages/setup.ts", out: "pages/setup.js", format: "esm" },
  { in: "src/inline/index.ts", out: "inline.js", format: "esm" },
  { in: "src/notify/index.ts", out: "notify.js", format: "esm" },
  { in: "src/content/index.ts", out: "content.js", format: "iife" },
  // Passkeys (PLAN §4 "Passkeys (D5b)"): MAIN-world shim, isolated bridge, confirm window.
  { in: "src/passkey/main-world.ts", out: "passkey-main.js", format: "iife" },
  { in: "src/content/passkey.ts", out: "passkey-content.js", format: "iife" },
  { in: "src/pages/passkey.ts", out: "pages/passkey.js", format: "esm" },
  // The in-page passkey bubble (DC-7).
  { in: "src/passkey/bubble.ts", out: "passkey-bubble.js", format: "esm" },
  // Phase 6: the rotation side panel.
  { in: "src/sidepanel/index.ts", out: "sidepanel.js", format: "esm" },
  // The account theme for every page (src/theme/boot.ts; static/*.html load it).
  { in: "src/theme/boot.ts", out: "theme.js", format: "iife" },
];

await Promise.all(
  entries.map((e) => build({ ...common, absWorkingDir: here, entryPoints: [e.in], outfile: join(out, e.out), format: e.format })),
);

cpSync(join(here, "static"), out, { recursive: true });

// System C v2 design assets (design v3, board 14), copied from their single sources into c2/ next to
// static/c2/base.css: the tokens, the bundled OFL fonts with their licences, the key mark. Fixed file
// lists, plain copies, so the output stays byte-identical (TM-R43); a missing source fails the build.
{
  const c2 = join(out, "c2");
  mkdirSync(join(c2, "fonts"), { recursive: true });
  const copy = (from, to) => writeFileSync(to, readFileSync(from));
  copy(join(root, "design", "tokens.css"), join(c2, "tokens.css"));
  const fonts = join(root, "crates", "pvault-ui", "fonts");
  for (const f of [
    "SpaceGrotesk-Regular.ttf",
    "SpaceGrotesk-Medium.ttf",
    "SpaceGrotesk-Bold.ttf",
    "FiraCode-Regular.ttf",
    "FiraCode-Medium.ttf",
    "FiraCode-SemiBold.ttf",
    "OFL-SpaceGrotesk.txt",
    "OFL-FiraCode.txt",
    "IBMPlexMono-Regular.ttf",
    "IBMPlexMono-Medium.ttf",
    "IBMPlexMono-SemiBold.ttf",
    "IBMPlexMono-Bold.ttf",
    "AmaticSC-Bold.ttf",
    "OFL-IBMPlexMono.txt",
    "OFL-AmaticSC.txt",
  ]) {
    copy(join(fonts, f), join(c2, "fonts", f));
  }
  copy(join(root, "design", "mark", "key-master.svg"), join(c2, "mark.svg"));
  copy(join(root, "design", "mark", "key-small.svg"), join(c2, "mark-small.svg"));
  // src/shared/mark.ts carries the same paths for DOM-built SVGs (shadow DOM, outline mark): keep them equal.
  const markTs = readFileSync(join(here, "src", "shared", "mark.ts"), "utf8");
  for (const [svg, constant] of [["key-master.svg", "MARK_MASTER_D"], ["key-small.svg", "MARK_SMALL_D"]]) {
    const d = readFileSync(join(root, "design", "mark", svg), "utf8").match(/ d="([^"]+)"/)?.[1];
    if (!d || !markTs.includes(`${constant} =\n  "${d}";`)) throw new Error(`src/shared/mark.ts ${constant} differs from design/mark/${svg}`);
  }
}

const manifest = JSON.parse(readFileSync(join(here, "manifest.template.json"), "utf8"));
manifest.version = version;
manifest.key = KEYS[name].key;
manifest.host_permissions = hostPermissions;
// D72 (api.md §18.5): the extension pages may connect only to themselves, their own `blob:` URLs (a
// file the popup hands the offscreen document for a paste) and the API, over https and its paste
// socket (wss). Everything else an extension page might fetch is refused.
{
  const api = new URL(config.apiBase).origin;
  const ws = api.replace(/^http/, "ws");
  const csp = manifest.content_security_policy.extension_pages;
  if (!csp.includes("@CONNECT_SRC@")) throw new Error("manifest.template.json: no @CONNECT_SRC@ in the CSP");
  manifest.content_security_policy.extension_pages = csp.replace("@CONNECT_SRC@", `'self' blob: ${api} ${ws}`);
}
if (name === "dev") manifest.name = `${manifest.name} (dev)`;
// `tabs` is in both builds (manifest.template.json): without it a subframe's message has no
// `sender.tab.url`, so cross-origin frames get no top URL and D49 (copy-only, allowed frame origins)
// can't work. The alternative, http(s) host permissions on every site, would be broader.
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 2) + "\n");

// The prod output must not carry the e2e hooks or anything that points at a local server (review P4A-4,
// P4B-11b): every .js file under dist/prod (wasm/ included), not just the worker and offscreen bundles.
if (name === "prod") {
  const FORBIDDEN = [
    /__pvaultDebug/,
    /debug\.probeMeta/,
    // page-visible e2e markers (dataset.pvaultX / dataset["pvaultX"] / data-pvault-x attributes in the page)
    /dataset(\.|\[["'`])pvault/,
    /pvault(Offer|LastFill|Inline|LoginForms|Save)\b/,
    /127\.0\.0\.1/,
    /\blocalhost\b/,
    /\[::1\]/,
  ];
  const walk = (dir) =>
    readdirSync(dir, { withFileTypes: true }).flatMap((d) => (d.isDirectory() ? walk(join(dir, d.name)) : d.name.endsWith(".js") ? [join(dir, d.name)] : []));
  for (const f of walk(out)) {
    const text = readFileSync(f, "utf8");
    for (const re of FORBIDDEN) {
      if (re.test(text)) throw new Error(`${relative(out, f)}: ${re} in a prod build (dev hook or loopback)`);
    }
  }
}

console.log(`built ${name} (${config.apiBase}) → ${relative(here, out)}`);
