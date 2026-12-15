// E2E runner: builds the page, then runs the compiled Playwright tests (build/e2e/) with node:test
// against ceremony-harness (a local pvault-server with the test-support fake gate).
//
//   npm run test:e2e
//
// Environment:
//   PVAULT_CEREMONY_HARNESS=<path>   the harness binary (default $CARGO_TARGET_DIR or ../../target,
//                                    debug/examples/ceremony-harness); build it with
//                                    cargo build --locked -p pvault-native --features transport --example ceremony-harness
//   PVAULT_E2E_BUILD_HARNESS=1       build it here first (needs cargo)
//   PVAULT_CHROMIUM=/usr/bin/chromium   a system Chromium (CI) instead of Playwright's
//   PLAYWRIGHT_BROWSERS_PATH         where Playwright's Chromium is (default: PVAULT_PLAYWRIGHT_BROWSERS
//                                    from local.env, used read-only; else it is downloaded once)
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
  // Full Chromium (new headless). The Phase 4 cache already has it; don't write into that cache.
  if (!P4 || env.PLAYWRIGHT_BROWSERS_PATH !== P4) {
    run(process.execPath, [join(here, "node_modules/playwright-core/cli.js"), "install", "--no-shell", "chromium"]);
  }
}

const target = env.CARGO_TARGET_DIR ?? join(repo, "target");
env.PVAULT_CEREMONY_HARNESS ??= join(target, "debug", "examples", "ceremony-harness");
if (env.PVAULT_E2E_BUILD_HARNESS === "1") {
  run("cargo", ["build", "--locked", "-q", "-p", "pvault-native", "--features", "transport", "--example", "ceremony-harness"], { cwd: repo });
}
if (!existsSync(env.PVAULT_CEREMONY_HARNESS)) {
  console.error(`ceremony-harness not found at ${env.PVAULT_CEREMONY_HARNESS}; set PVAULT_E2E_BUILD_HARNESS=1 or PVAULT_CEREMONY_HARNESS`);
  process.exit(1);
}

const dist = mkdtempSync(join(tmpdir(), "pvault-ceremony-dist-"));
try {
  run(process.execPath, [join(here, "build.mjs"), "--out", dist]);
  env.PVAULT_CEREMONY_DIST = dist;
  run(process.execPath, ["--test", "--test-concurrency=1", "--test-reporter=spec", join(here, "build/e2e/e2e/")]);
} finally {
  rmSync(dist, { recursive: true, force: true });
}
