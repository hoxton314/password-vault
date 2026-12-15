// E2E runner: makes sure a Chromium is there, builds the dev extension (TS only unless PVAULT_E2E_WASM=1),
// then runs the compiled Playwright tests in build/e2e/ with node:test, one file at a time.
//
//   npm run test:e2e
//
// Environment:
//   PVAULT_CHROMIUM=/usr/bin/chromium   use this browser (CI: Debian's chromium) instead of downloading
//   PLAYWRIGHT_BROWSERS_PATH            where Playwright's Chromium is downloaded (default:
//                                       PVAULT_PLAYWRIGHT_BROWSERS from local.env, if set)
//   PVAULT_E2E_API_PORT=<port>          port of the local API the dev build talks to (default: a free
//                                       port picked here, so parallel runs on one machine don't clash)
//   PVAULT_E2E_WASM=1                   build the WASM too (needs cargo); otherwise dist/dev/wasm stays as is
//   PVAULT_WASM_PREBUILT=<dir>          copy the WASM from <dir> into dist/dev/wasm (build.sh)
//   PVAULT_EXT_HARNESS=<path>           the ext-harness binary (default: $CARGO_TARGET_DIR or
//                                       ../target, debug/examples/ext-harness)
//   PVAULT_E2E_FILES="a.test.js …"      run only these compiled test files (names in build/e2e/e2e/)
//   PVAULT_HEADED=1                     show the browser

import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { createServer } from "node:net";
import { join } from "node:path";
import { loadExtensionKeys } from "../../scripts/lib/extension-keys.mjs";
import { localSetting } from "../../scripts/lib/local-env.mjs";
import { loadProfile } from "../../scripts/lib/profile.mjs";

const ext = join(import.meta.dirname, "..");
const env = { ...process.env };

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: "inherit", cwd: ext, env, ...opts });
  if (r.status !== 0) process.exit(r.status ?? 1);
}

// The dev build and the harness both follow the deployment profile; the tests need its host, its
// app id and the extension ids too.
const profile = loadProfile();
env.PVAULT_E2E_RP_ID = profile.host;
env.PVAULT_E2E_NATIVE_HOST = profile.appId;
// The ids of the dev build under test and of the prod build, from the same key files as build.mjs
// (PVAULT_EXTENSION_KEYS or keys/): support.ts reads them.
const keys = loadExtensionKeys();
env.PVAULT_E2E_EXTENSION_ID = keys.dev.id;
env.PVAULT_E2E_PROD_EXTENSION_ID = keys.prod.id;

// setup.test.ts saves its screenshots under PVAULT_SHOTS_ROOT (local.env) when that is set.
if (!env.PVAULT_E2E_SHOTS && localSetting("PVAULT_SHOTS_ROOT")) env.PVAULT_E2E_SHOTS = join(localSetting("PVAULT_SHOTS_ROOT"), "setup");

if (!env.PVAULT_CHROMIUM) {
  const shared = localSetting("PVAULT_PLAYWRIGHT_BROWSERS");
  if (!env.PLAYWRIGHT_BROWSERS_PATH && shared) env.PLAYWRIGHT_BROWSERS_PATH = shared;
  // Full Chromium (new headless), not the headless shell: the shell can't load extensions.
  run(process.execPath, [join(ext, "node_modules/playwright-core/cli.js"), "install", "--no-shell", "chromium"]);
}

async function freePort() {
  const s = createServer();
  await new Promise((r) => s.listen(0, "127.0.0.1", r));
  const { port } = s.address();
  await new Promise((r) => s.close(r));
  return String(port);
}

env.PVAULT_E2E_API_PORT ??= await freePort();
env.PVAULT_API_BASE = `http://127.0.0.1:${env.PVAULT_E2E_API_PORT}`;
const withWasm = env.PVAULT_E2E_WASM === "1" || Boolean(env.PVAULT_WASM_PREBUILT);
run(join(ext, "build.sh"), withWasm ? ["dev"] : ["--no-wasm", "dev"]);
if (!existsSync(join(ext, "dist/dev/wasm/pvault_wasm_bg.wasm"))) {
  console.error("dist/dev/wasm is empty: set PVAULT_WASM_PREBUILT=<dir> or PVAULT_E2E_WASM=1");
  process.exit(1);
}

const dir = join(ext, "build/e2e/e2e/");
const files = env.PVAULT_E2E_FILES ? env.PVAULT_E2E_FILES.split(/\s+/).filter(Boolean).map((f) => join(dir, f)) : [dir];
run(process.execPath, ["--test", "--test-concurrency=1", "--test-reporter=spec", ...files]);
