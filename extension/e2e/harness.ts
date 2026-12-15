// Hook for the real-server e2e tests: starts `ext-harness` (crates/pvault-native/examples/ext-harness.rs,
// BRIEF-P4 "E2E harness") and reads the state.json it writes. Not used by the smoke test.
//
//   const h = await startHarness({ binary, port: API_PORT, seed: "e2e/seed.json" });
//   … h.state.credentials → CDP WebAuthn virtual authenticator; h.mp() → the synthetic MP …
//   await h.stop();
//
// The dev build's API base must be http://127.0.0.1:<port> (run.mjs builds it with PVAULT_E2E_API_PORT).

import { type ChildProcess, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { EXTENSION_ID } from "./support.js";

export interface HarnessCredential {
  readonly credential_id: string;
  readonly private_key_pkcs8: string;
  readonly user_handle: string;
  readonly rp_id: string;
  readonly sign_count: number;
}

export interface HarnessState {
  readonly api_base: string;
  readonly username: string;
  readonly mp_file: string;
  readonly credentials: readonly HarnessCredential[];
}

export interface Harness {
  readonly state: HarnessState;
  /** The synthetic master password (read from mp_file; never logged). */
  mp(): string;
  stop(): Promise<void>;
}

export interface HarnessOptions {
  /** Path of the built ext-harness binary (e.g. $CARGO_TARGET_DIR/debug/examples/ext-harness). */
  readonly binary: string;
  readonly port: number;
  readonly seed: string;
  readonly extensionId?: string;
  readonly timeoutMs?: number;
}

function parseState(v: unknown): HarnessState {
  const o = v as Record<string, unknown>;
  if (typeof o?.["api_base"] !== "string" || typeof o["username"] !== "string" || typeof o["mp_file"] !== "string" || !Array.isArray(o["credentials"])) {
    throw new Error("ext-harness: malformed state.json");
  }
  return o as unknown as HarnessState;
}

export async function startHarness(o: HarnessOptions): Promise<Harness> {
  const dir = mkdtempSync(join(tmpdir(), "pvault-harness-"));
  const out = join(dir, "state.json");
  const child: ChildProcess = spawn(
    o.binary,
    ["--dir", join(dir, "server"), "--port", String(o.port), "--extension-id", o.extensionId ?? EXTENSION_ID, "--seed", o.seed, "--out", out],
    { stdio: ["ignore", "ignore", "inherit"] },
  );
  const deadline = Date.now() + (o.timeoutMs ?? 120_000);
  let exited: number | null = null;
  child.once("exit", (code) => (exited = code ?? -1));
  while (!existsSync(out)) {
    if (exited !== null) throw new Error(`ext-harness exited (${exited}) before writing state.json`);
    if (Date.now() > deadline) {
      child.kill("SIGTERM");
      throw new Error("ext-harness: timed out waiting for state.json");
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  // The file is written once complete (0600); retry briefly if we caught it mid-write.
  let state: HarnessState | null = null;
  for (let i = 0; i < 20 && !state; i++) {
    try {
      state = parseState(JSON.parse(readFileSync(out, "utf8")));
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  if (!state) throw new Error("ext-harness: unreadable state.json");
  const s = state;
  return {
    state: s,
    mp: () => readFileSync(s.mp_file, "utf8").replace(/\n$/, ""),
    async stop() {
      if (exited === null) {
        const done = new Promise((r) => child.once("exit", r));
        child.kill("SIGTERM");
        await done;
      }
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
