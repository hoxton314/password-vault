// The `send` the WASM core calls for every API request (pvault-wasm `SendFn`).
//
// - Same-origin `fetch` of a relative `/v1/...` path with `credentials: "same-origin"`: the session is
//   the HttpOnly `__Host-pvault` cookie (api.md §1.5, §4.16), which the browser attaches itself. The
//   viewer never sends an `Authorization` header (refused here even if the core asked for one).
// - `cache: "no-store"`, `redirect: "error"`, `referrerPolicy: "no-referrer"`; a 30 s deadline for the
//   whole exchange and a 64 MiB response cap (as the extension's transport), else `transport`.
// - Never logs bodies or headers.

import type { SendFn } from "pvault-wasm-glue";
import { allowedCall, FORBIDDEN_HEADERS } from "./logic.js";

const TIMEOUT_MS = 30_000;
const MAX_BODY_BYTES = 64 * 1024 * 1024;
let selfRevoke = false;
let keepaliveOn = false;

/**
 * The page is going away (`pagehide`): requests from now on are `keepalive`, so the lock's
 * `session/end` can outlive the page (review V4).
 */
export function keepalive(on: boolean): void {
  keepaliveOn = on;
}

/** "Forget this browser" is running: the one self-revoke may go out (`allowedCall`). */
export function allowSelfRevoke(on: boolean): void {
  selfRevoke = on;
}

async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get("content-length") ?? "NaN");
  if (Number.isFinite(declared) && declared > max) throw new Error("transport");
  if (!res.body) return new Uint8Array(await res.arrayBuffer());
  const reader = res.body.getReader();
  const parts: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      void reader.cancel().catch(() => undefined);
      for (const p of parts) p.fill(0);
      throw new Error("transport");
    }
    parts.push(value);
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.byteLength;
    p.fill(0);
  }
  return out;
}

/**
 * The viewer only reads, signs in, enrols itself and ends its own session or revokes its own device
 * (D38, §4.16): anything outside `allowedCall` never leaves the page.
 */
export const send: SendFn = async (req) => {
  if (!allowedCall(req.method, req.path, selfRevoke)) throw new Error("transport");
  const headers = new Headers();
  for (const [k, v] of req.headers) {
    const name = k.toLowerCase();
    if (FORBIDDEN_HEADERS.has(name)) throw new Error("transport");
    headers.append(name, v);
  }
  let res: Response;
  const signal = AbortSignal.timeout(TIMEOUT_MS);
  try {
    res = await fetch(req.path, {
      method: req.method,
      headers,
      body: req.body === null ? null : (req.body as BodyInit),
      credentials: "same-origin",
      cache: "no-store",
      redirect: "error",
      referrerPolicy: "no-referrer",
      mode: "same-origin",
      keepalive: keepaliveOn,
      signal,
    });
  } catch {
    throw new Error("transport");
  }
  let body: Uint8Array;
  try {
    body = await readCapped(res, MAX_BODY_BYTES);
  } catch {
    throw new Error("transport");
  }
  const out: [string, string][] = [];
  res.headers.forEach((value, key) => out.push([key.toLowerCase(), value]));
  return { status: res.status, headers: out, body };
};
