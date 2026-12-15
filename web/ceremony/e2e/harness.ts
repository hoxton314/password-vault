// Starts `ceremony-harness` (crates/pvault-native/examples/ceremony-harness.rs) and talks to it over
// its stdin/stdout line protocol. Test only: synthetic account, fake gate.

import { type ChildProcessByStdio, spawn } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";

export interface HarnessCredential {
  readonly credential_id: string;
  readonly private_key_pkcs8: string;
  readonly user_handle: string;
  readonly rp_id: string;
  readonly sign_count: number;
}

export interface HarnessCeremony {
  readonly ceremony_id: string;
  readonly kind: string;
  readonly handoff_url: string;
}

export interface HarnessState {
  readonly api_base: string;
  readonly enrol: HarnessCeremony;
  readonly device_name: string;
  readonly fingerprint: string;
  readonly credentials: readonly HarnessCredential[];
}

export interface Harness {
  readonly state: HarnessState;
  /** One command (`status`, `finish`, `stepup <purpose>`, `key_add`); resolves with its JSON answer. */
  command(line: string): Promise<{ ok: boolean; result?: any; error?: string }>;
  stop(): Promise<void>;
}

export async function startHarness(binary: string, staticDir: string): Promise<Harness> {
  if (!existsSync(binary)) throw new Error(`ceremony-harness not built: ${binary}`);
  const dir = mkdtempSync(join(tmpdir(), "pvault-ceremony-"));
  const out = join(dir, "state.json");
  const child: ChildProcessByStdio<Writable, Readable, null> = spawn(
    binary,
    ["--dir", join(dir, "server"), "--port", "0", "--static-dir", staticDir, "--out", out],
    { stdio: ["pipe", "pipe", "inherit"] },
  );
  const lines = createInterface({ input: child.stdout });
  const queue: string[] = [];
  const waiters: ((l: string) => void)[] = [];
  lines.on("line", (l) => {
    const w = waiters.shift();
    if (w) w(l);
    else queue.push(l);
  });
  let exited: number | null = null;
  child.once("exit", (code) => {
    exited = code ?? -1;
    for (const w of waiters.splice(0)) w("");
  });
  const next = (timeoutMs: number) =>
    new Promise<string>((resolve, reject) => {
      const q = queue.shift();
      if (q !== undefined) return resolve(q);
      if (exited !== null) return reject(new Error(`ceremony-harness exited (${exited})`));
      const t = setTimeout(() => reject(new Error("ceremony-harness: timed out")), timeoutMs);
      waiters.push((l) => {
        clearTimeout(t);
        if (l === "" && exited !== null) reject(new Error(`ceremony-harness exited (${exited})`));
        else resolve(l);
      });
    });
  const ready = await next(180_000);
  if (!ready.startsWith("ready ")) throw new Error(`ceremony-harness: unexpected first line`);
  const state = JSON.parse(readFileSync(out, "utf8")) as HarnessState;
  return {
    state,
    async command(line) {
      child.stdin.write(`${line}\n`);
      return JSON.parse(await next(60_000));
    },
    async stop() {
      if (exited === null) {
        const done = new Promise((r) => child.once("exit", r));
        child.stdin.end();
        child.kill("SIGTERM");
        await done;
      }
      rmSync(dir, { recursive: true, force: true });
    },
  };
}
