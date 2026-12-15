// Synthetic test sites for the e2e tests: an http and an https server on loopback (throwaway
// self-signed certificate made at test time with openssl), reached by name through
// `--host-resolver-rules` (MAP login.test 127.0.0.1, …), and a fake API for the dev build.

import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer as createHttpServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { crc32, deflateSync } from "node:zlib";
import { join } from "node:path";

export type Handler = (req: IncomingMessage, res: ServerResponse) => void;

export const LOGIN_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Login</title></head><body>
<form action="/done" method="post">
<label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button>
</form></body></html>`;

/** A synthetic `size`×`size` (default 32) RGBA PNG of one colour (the site's favicon). */
export function solidPng(r: number, g: number, b: number, size = 32): Buffer {
  const chunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length);
    const td = Buffer.concat([Buffer.from(type, "ascii"), data]);
    const crc = Buffer.alloc(4);
    crc.writeUInt32BE(crc32(td) >>> 0);
    return Buffer.concat([len, td, crc]);
  };
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  const rows: Buffer[] = [];
  for (let y = 0; y < size; y++) {
    const row = Buffer.alloc(1 + size * 4);
    for (let x = 0; x < size; x++) row.set([r, g, b, 255], 1 + x * 4);
    rows.push(row);
  }
  return Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), chunk("IHDR", ihdr), chunk("IDAT", deflateSync(Buffer.concat(rows))), chunk("IEND", Buffer.alloc(0))]);
}

/** LOGIN_PAGE with a favicon link to `/favicon.png` (item icons, data-model §17). */
export const ICON_LOGIN_PAGE = LOGIN_PAGE.replace("<title>Login</title>", '<title>Login</title><link rel="icon" type="image/png" href="/favicon.png">');

export function html(body: string): Handler {
  return (_req, res) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
    res.end(body);
  };
}

function routes(table: Readonly<Record<string, Handler>>): Handler {
  return (req, res) => {
    const path = new URL(req.url ?? "/", "http://x").pathname;
    const h = table[path];
    if (h) h(req, res);
    else {
      res.writeHead(404);
      res.end();
    }
  };
}

async function listen(server: Server, port = 0): Promise<number> {
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  return (server.address() as AddressInfo).port;
}

/** A throwaway self-signed certificate for the given names (openssl CLI). */
export function selfSignedCert(names: readonly string[]): { key: Buffer; cert: Buffer } {
  const dir = mkdtempSync(join(tmpdir(), "pvault-e2e-cert-"));
  try {
    execFileSync("openssl", [
      "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
      "-subj", `/CN=${names[0]}`, "-addext", `subjectAltName=${names.map((n) => `DNS:${n}`).join(",")}`,
      "-keyout", join(dir, "key.pem"), "-out", join(dir, "cert.pem"),
    ], { stdio: "ignore" });
    return { key: readFileSync(join(dir, "key.pem")), cert: readFileSync(join(dir, "cert.pem")) };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export interface Sites {
  readonly httpPort: number;
  readonly httpsPort: number;
  /** For `launch({ hostRules })`. */
  readonly hostRules: string[];
  url(scheme: "http" | "https", host: string, path: string): string;
  close(): Promise<void>;
}

export async function startSites(hosts: readonly string[], table: Readonly<Record<string, Handler>>): Promise<Sites> {
  const handler = routes(table);
  const http = createHttpServer(handler);
  const https = createHttpsServer(selfSignedCert(hosts), handler);
  const httpPort = await listen(http);
  const httpsPort = await listen(https);
  return {
    httpPort,
    httpsPort,
    hostRules: hosts.map((h) => `MAP ${h} 127.0.0.1`),
    url: (scheme, host, path) => `${scheme}://${host}:${scheme === "http" ? httpPort : httpsPort}${path}`,
    async close() {
      await Promise.all([new Promise((r) => http.close(r)), new Promise((r) => https.close(r))]);
    },
  };
}

/** A stand-in API on 127.0.0.1:<port> answering GET /v1/meta (for transport/IP-check tests without the real server). */
export async function startFakeApi(port: number): Promise<{ requests: Array<{ path: string; nonce: string | undefined }>; close(): Promise<void> }> {
  const requests: Array<{ path: string; nonce: string | undefined }> = [];
  const server = createHttpServer((req, res) => {
    const nonce = req.headers["pvault-req-nonce"];
    requests.push({ path: req.url ?? "", nonce: typeof nonce === "string" ? nonce : undefined });
    if (req.url === "/v1/meta") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ server_version: "0.0.0", api_versions: [1] }));
    } else {
      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "not_found" }));
    }
  });
  await listen(server, port);
  return { requests, close: () => new Promise((r) => server.close(() => r())) };
}
