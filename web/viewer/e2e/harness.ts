// Starts `web-harness` (crates/pvault-native/examples/web-harness.rs): a dev server serving the built
// viewer, with a synthetic account seeded with items of several kinds. Test only: fake gate,
// synthetic secrets. It prints `ready <state.json>` and runs until SIGTERM.

import { type ChildProcessByStdio, spawn } from "node:child_process";
import type { Readable } from "node:stream";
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

export interface HarnessItem {
  readonly item_id: string;
  readonly type: string;
  readonly title: string;
  readonly [k: string]: unknown;
}

export interface HarnessState {
  readonly api_base: string;
  readonly web_origin: string;
  readonly username: string;
  readonly mp_file: string;
  readonly account_id: string;
  readonly vault_id: string;
  readonly items: Readonly<Record<string, HarnessItem>>;
  readonly credentials: readonly HarnessCredential[];
}

export interface Harness {
  readonly state: HarnessState;
  /** The synthetic master password (read from `mp_file`). */
  readonly mp: string;
  stop(): Promise<void>;
}

export async function startHarness(binary: string, staticDir: string): Promise<Harness> {
  if (!existsSync(binary)) throw new Error(`web-harness not built: ${binary}`);
  const dir = mkdtempSync(join(tmpdir(), "pvault-viewer-"));
  const out = join(dir, "state.json");
  const child: ChildProcessByStdio<null, Readable, null> = spawn(
    binary,
    ["--dir", join(dir, "server"), "--port", "0", "--static", staticDir, "--out", out],
    { stdio: ["ignore", "pipe", "inherit"] },
  );
  const lines = createInterface({ input: child.stdout });
  let exited: number | null = null;
  const ready = await new Promise<string>((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("web-harness: timed out")), 180_000);
    lines.once("line", (l) => {
      clearTimeout(t);
      resolve(l);
    });
    child.once("exit", (code) => {
      exited = code ?? -1;
      clearTimeout(t);
      reject(new Error(`web-harness exited (${exited})`));
    });
  });
  if (!ready.startsWith("ready ")) throw new Error("web-harness: unexpected first line");
  const state = JSON.parse(readFileSync(out, "utf8")) as HarnessState;
  const mp = readFileSync(state.mp_file, "utf8").replace(/\n$/, "");
  return {
    state,
    mp,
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
