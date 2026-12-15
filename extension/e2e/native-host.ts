// A fake native-messaging host (the profile's app id) for the e2e tests (TM-R47, BRIEF-P4 decision 2).
// Speaks Chromium's framing (4-byte native-endian length + UTF-8 JSON) on stdin/stdout like
// crates/pvault-nm-host, and relays to the test over a unix socket: every message the extension sends
// arrives in `received`, and `push(msg)` sends a message to the extension.
//
// The host manifest goes into `<profile>/NativeMessagingHosts/` (Chromium on Linux reads per-user hosts
// from the user-data dir), with `allowed_origins` = the pinned extension origin. Install it before the
// browser starts.

import { chmodSync, mkdirSync, writeFileSync } from "node:fs";
import { type Server, type Socket, createServer } from "node:net";
import { join } from "node:path";
import type { FakeDaemon } from "./fake-daemon.js";
import { EXTENSION_ORIGIN } from "./support.js";

/** The dev build's native host name: the deployment profile's app id (run.mjs exports it). */
export const NATIVE_HOST_NAME = process.env["PVAULT_E2E_NATIVE_HOST"] ?? "org.example.pvault";

// The host program (plain Node, no deps). Without a fake daemon it answers `hello` itself so the
// handshake doesn't depend on the test (protocol 1 → `welcome`; anything else → `version_mismatch`, as
// a v1-only host would); everything else is relayed. With a fake daemon (D65, fake-daemon.ts) it is a
// pure relay, like pvault-nm-host.
const HOST_SOURCE = `
import { connect } from "node:net";
const ctl = connect(process.env.PVAULT_FAKE_HOST_CTL);
let buf = Buffer.alloc(0);
let ctlBuf = "";
function write(msg) {
  const body = Buffer.from(JSON.stringify(msg), "utf8");
  const head = Buffer.alloc(4);
  head.writeUInt32LE(body.length, 0);
  process.stdout.write(Buffer.concat([head, body]));
}
process.stdin.on("data", (chunk) => {
  buf = Buffer.concat([buf, chunk]);
  while (buf.length >= 4) {
    const n = buf.readUInt32LE(0);
    if (buf.length < 4 + n) break;
    const msg = JSON.parse(buf.subarray(4, 4 + n).toString("utf8"));
    buf = buf.subarray(4 + n);
    ctl.write(JSON.stringify({ from: "extension", msg }) + "\\n");
    if (msg && msg.type === "hello" && process.env.PVAULT_FAKE_HOST_DAEMON !== "1") {
      if (msg.protocol === 1) write({ type: "welcome", id: msg.id, protocol: 1, host_version: "0.0.0-e2e", state: "unlocked" });
      else write({ type: "error", id: msg.id, code: "version_mismatch", message: "protocol 1 only" });
    }
  }
});
process.stdin.on("end", () => { ctl.end(); process.exit(0); });
ctl.on("data", (d) => {
  ctlBuf += d.toString("utf8");
  let i;
  while ((i = ctlBuf.indexOf("\\n")) >= 0) {
    const line = ctlBuf.slice(0, i);
    ctlBuf = ctlBuf.slice(i + 1);
    if (line) write(JSON.parse(line));
  }
});
ctl.on("close", () => process.exit(0));
`;

export interface FakeNativeHost {
  /** Messages the extension sent, in order (across reconnects). */
  readonly received: unknown[];
  /** How many times the browser started the host. */
  connections(): number;
  /** Resolves when the host is connected and has seen a message of `type` (default `hello`). */
  waitFor(type?: string, timeoutMs?: number): Promise<void>;
  /** Sends a message to the extension through every connected host process. */
  push(msg: unknown): void;
  close(): Promise<void>;
}

/** Writes the host program + manifest for `profileDir` and starts the control socket. */
export async function installFakeNativeHost(profileDir: string, workDir: string, daemon: FakeDaemon | null = null): Promise<FakeNativeHost> {
  mkdirSync(workDir, { recursive: true });
  const ctlPath = join(workDir, "native-host.sock");
  const script = join(workDir, "native-host.mjs");
  const wrapper = join(workDir, "native-host.sh");
  writeFileSync(script, HOST_SOURCE, { mode: 0o600 });
  writeFileSync(
    wrapper,
    `#!/bin/sh\nPVAULT_FAKE_HOST_CTL='${ctlPath}' PVAULT_FAKE_HOST_DAEMON='${daemon ? "1" : "0"}' exec '${process.execPath}' '${script}' "$@"\n`,
    { mode: 0o700 },
  );
  chmodSync(wrapper, 0o700);
  const hostsDir = join(profileDir, "NativeMessagingHosts");
  mkdirSync(hostsDir, { recursive: true });
  writeFileSync(
    join(hostsDir, `${NATIVE_HOST_NAME}.json`),
    JSON.stringify({
      name: NATIVE_HOST_NAME,
      description: "Password Vault e2e fake host",
      path: wrapper,
      type: "stdio",
      allowed_origins: [`${EXTENSION_ORIGIN}/`],
    }),
  );

  const received: unknown[] = [];
  const sockets = new Set<Socket>();
  let count = 0;
  const waiters: Array<() => void> = [];
  const server: Server = createServer((sock) => {
    count++;
    sockets.add(sock);
    const conn = { n: count, send: (m: unknown) => sock.write(JSON.stringify(m) + "\n"), close: () => sock.end() };
    daemon?.attach(conn);
    sock.on("close", () => daemon?.detach(conn));
    let b = "";
    sock.on("data", (d) => {
      b += d.toString("utf8");
      let i;
      while ((i = b.indexOf("\n")) >= 0) {
        const line = b.slice(0, i);
        b = b.slice(i + 1);
        if (!line) continue;
        const m = JSON.parse(line) as { msg: unknown };
        received.push(m.msg);
        daemon?.handle(conn, m.msg as Record<string, unknown>);
        for (const w of waiters.splice(0)) w();
      }
    });
    sock.on("close", () => sockets.delete(sock));
    sock.on("error", () => sockets.delete(sock));
  });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(ctlPath, () => resolve());
  });

  const has = (type: string): boolean =>
    received.some((m) => typeof m === "object" && m !== null && (m as Record<string, unknown>)["type"] === type) && sockets.size > 0;

  return {
    received,
    connections: () => count,
    async waitFor(type = "hello", timeoutMs = 15_000) {
      const deadline = Date.now() + timeoutMs;
      while (!has(type)) {
        if (Date.now() > deadline) throw new Error(`fake native host: no ${type} within ${timeoutMs} ms`);
        await new Promise<void>((r) => {
          waiters.push(r);
          setTimeout(r, 200);
        });
      }
    },
    push(msg) {
      for (const s of sockets) s.write(JSON.stringify(msg) + "\n");
    },
    async close() {
      for (const s of sockets) s.destroy();
      await new Promise<void>((r) => server.close(() => r()));
    },
  };
}
