// E2E runner: builds the viewer (with the WASM from --wasm / ./wasm), then runs the compiled
// Playwright tests (build/e2e/) with node:test against web-harness (a local pvault-server with the
// test-support fake gate, serving the built viewer).
//
//   npm run test:e2e
//
// Environment:
//   PVAULT_WEB_HARNESS=<path>        the harness binary (default $CARGO_TARGET_DIR or ../../target,
//                                    debug/examples/web-harness); build it with
//                                    cargo build --locked -p pvault-native --features transport --example web-harness
//   PVAULT_E2E_BUILD_HARNESS=1       build it here first (needs cargo)
//   PVAULT_WASM_DIR=<dir>            the WASM (build-wasm.sh output; default ./wasm)
//   PVAULT_CHROMIUM=/usr/bin/chromium   a system Chromium (CI) instead of Playwright's
//   PLAYWRIGHT_BROWSERS_PATH         where Playwright's Chromium is (default: PVAULT_PLAYWRIGHT_BROWSERS
//                                    from local.env, used read-only)
//   PVAULT_E2E_SHOTS=<dir>           also save a screenshot per board state and size there
//   PVAULT_HEADED=1                  show the browser

import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { localSetting } from "../../../scripts/lib/local-env.mjs";
import { loadProfile } from "../../../scripts/lib/profile.mjs";

const here = resolve(import.meta.dirname, "..");
const repo = resolve(here, "..", "..");
const env = { ...process.env };
// The harness server takes its web origin from pvault-core (the deployment profile); the tests
// route the same origin to it.
env.PVAULT_E2E_ORIGIN = loadProfile().origin;

function run(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, { stdio: "inherit", cwd: here, env, ...opts });
  if (r.status !== 0) process.exit(r.status ?? 1);
}

if (!env.PVAULT_CHROMIUM) {
  const P4 = localSetting("PVAULT_PLAYWRIGHT_BROWSERS");
  if (!env.PLAYWRIGHT_BROWSERS_PATH && P4 && existsSync(P4)) env.PLAYWRIGHT_BROWSERS_PATH = P4;
  if (!P4 || env.PLAYWRIGHT_BROWSERS_PATH !== P4) {
    run(process.execPath, [join(here, "node_modules/playwright-core/cli.js"), "install", "--no-shell", "chromium"]);
  }
}

const target = env.CARGO_TARGET_DIR ?? join(repo, "target");
env.PVAULT_WEB_HARNESS ??= join(target, "debug", "examples", "web-harness");
if (env.PVAULT_E2E_BUILD_HARNESS === "1") {
  run("cargo", ["build", "--locked", "-q", "-p", "pvault-native", "--features", "transport", "--example", "web-harness"], { cwd: repo });
}
if (!existsSync(env.PVAULT_WEB_HARNESS)) {
  console.error(`web-harness not found at ${env.PVAULT_WEB_HARNESS}; set PVAULT_E2E_BUILD_HARNESS=1 or PVAULT_WEB_HARNESS`);
  process.exit(1);
}

// The paste socket bridge (e2e/support.ts) uses Node's WebSocket client (flagged on Node 20).
if (Number(process.versions.node.split(".")[0]) < 22 && !(env.NODE_OPTIONS ?? "").includes("--experimental-websocket")) {
  env.NODE_OPTIONS = `${env.NODE_OPTIONS ?? ""} --experimental-websocket`.trim();
}

const dist = mkdtempSync(join(tmpdir(), "pvault-viewer-dist-"));
try {
  run(process.execPath, [join(here, "build.mjs"), "--out", dist, "--wasm", env.PVAULT_WASM_DIR ?? join(here, "wasm")]);
  env.PVAULT_VIEWER_DIST = dist;
  const only = process.argv.slice(2);
  const files = only.length > 0 ? only.map((f) => join(here, "build/e2e/e2e", f)) : [join(here, "build/e2e/e2e/")];
  run(process.execPath, ["--test", "--test-concurrency=1", "--test-reporter=spec", ...files]);
} finally {
  rmSync(dist, { recursive: true, force: true });
}
