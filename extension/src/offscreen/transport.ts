// The JS transport the WASM core calls (`send`, BRIEF-P4 contract). Runs in the offscreen document.
//
// - `fetch` with `credentials: "omit"` (no cookies: the extension authenticates with its own token),
//   `cache: "no-store"`, `redirect: "error"` (a redirect off the API is never followed),
//   `referrerPolicy: "no-referrer"`. Only paths under `/v1/` on the configured API base.
// - Server identity (api.md §2): every request carries a fresh nonce header; before the response goes
//   back to the core, the service worker must have seen that response come from an expected IP
//   (src/background/ip-check.ts). Before a request when nothing was verified in the last few seconds,
//   a `GET /v1/meta` probe goes first, so an `AuthKey`, token or ceremony is only sent after the API
//   answered from an expected IP. Only with a pin (api.md §21.3): an unpinned build (`pinned: false`,
//   no server address in the deployment profile) relies on DNS + Web PKI, waits for no verdict and
//   sends no probe.
// - Every exchange has a 30 s deadline (AbortSignal, the body read included) and a 64 MiB response cap
//   (review P4B-11c): sync pages end once they pass 16 MiB (api.md §5.2), so a bigger body is hostile.
//   Either one is a `transport` error.
// - Never logs bodies or headers. Errors carry only a code.
//
// Pure apart from the injected `fetch`, verdict lookup, nonce source and clock.

import type { Verdict } from "../background/ip-check.js";
import { CodeError } from "../shared/port-rpc.js";
import type { Send, TransportRequest, TransportResponse } from "./wasm-api.js";

export interface TransportDeps {
  /** API origin, no trailing slash. */
  readonly apiBase: string;
  /** Lower-case header name for the nonce. */
  readonly nonceHeader: string;
  readonly fetch: typeof fetch;
  /** Asks the service worker for the IP verdict of the response that carried `nonce`. */
  readonly verdict: (nonce: string) => Promise<Verdict>;
  /** Whether the build pins the server's address (BuildConfig.pinned; default true). Without a pin
   *  there is no `ip` check (api.md §21.3): no verdict, no meta probe. */
  readonly pinned?: boolean;
  readonly nonce: () => string;
  readonly now: () => number;
  /** A verified response younger than this skips the meta probe. */
  readonly verifiedForMs?: number;
  /** Deadline of one exchange, body included (default 30 s). */
  readonly timeoutMs?: number;
  /** Largest response body accepted (default 64 MiB). */
  readonly maxBodyBytes?: number;
}

export const TIMEOUT_MS = 30_000;
export const MAX_BODY_BYTES = 64 * 1024 * 1024;
/**
 * D72: a paste file's blob (`GET /v1/pastes/{id}/blob`, api §18.4) may be as large as the server's
 * file limit (at most 256 MiB, data-model §18.3) plus the STREAM overhead; it gets its own cap and a
 * longer deadline. Parts going up are 8 MiB, so only this download needs it.
 */
export const MAX_PASTE_BLOB_BYTES = 260 * 1024 * 1024;
export const PASTE_BLOB_TIMEOUT_MS = 10 * 60_000;
const PASTE_BLOB_PATH = /^\/v1\/pastes\/[A-Za-z0-9_-]{1,64}\/blob$/;

/** Whether `req` downloads a paste blob (the bigger cap and deadline). */
export function isPasteBlob(req: { readonly method: string; readonly path: string }): boolean {
  return req.method === "GET" && PASTE_BLOB_PATH.test(req.path);
}

/** Reads a body up to `max` bytes, or throws `transport` (and cancels the stream). */
async function readCapped(res: Response, max: number): Promise<Uint8Array> {
  const declared = Number(res.headers.get("content-length") ?? "NaN");
  if (Number.isFinite(declared) && declared > max) throw new CodeError("transport");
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
      throw new CodeError("transport");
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

const METHODS = new Set(["GET", "POST", "PUT", "DELETE", "PATCH"]);
/** Request headers the core may set; anything else is refused (the transport adds the nonce itself). */
const FORBIDDEN_HEADERS = new Set(["host", "cookie", "origin", "referer", "connection", "content-length"]);

/** Accepts `/v1/...` paths with an optional query; no fragments, no dot segments, no `//`. */
export function isApiPath(path: string): boolean {
  if (!path.startsWith("/v1/") || path.length > 4096) return false;
  if (path.includes("#") || path.includes("\\") || path.includes("//")) return false;
  const p = path.split("?")[0]!;
  return !p.split("/").some((seg) => seg === "." || seg === ".." || /%2e/i.test(seg) || /%2f/i.test(seg));
}

export interface Transport {
  readonly send: Send;
  /** Forget the last verification (e.g. after a network change). */
  reset(): void;
  /**
   * The identity failure (`server_identity` / `server_unverified`) since the last call, or null. The
   * core turns every rejected `send` into `transport`; the offscreen document uses this to report the
   * real reason (e2e: the popup said "Can't reach the server" on an IP mismatch).
   */
  takeIdentityFailure(): string | null;
  /** Aborts every exchange in flight (a lock, P6E-7): each fails with `transport`. */
  abortAll(): void;
}

export function makeTransport(d: TransportDeps): Transport {
  const verifiedFor = d.verifiedForMs ?? 5_000;
  const pinned = d.pinned ?? true;
  const timeoutMs = d.timeoutMs ?? TIMEOUT_MS;
  const maxBody = d.maxBodyBytes ?? MAX_BODY_BYTES;
  let lastVerified = -Infinity;
  let probing: Promise<void> | null = null;
  let identityFailure: string | null = null;
  const inflight = new Set<AbortController>();

  function check(req: TransportRequest): Headers {
    if (!METHODS.has(req.method) || !isApiPath(req.path)) throw new CodeError("transport");
    const headers = new Headers();
    for (const [k, v] of req.headers) {
      const name = k.toLowerCase();
      if (FORBIDDEN_HEADERS.has(name) || name === d.nonceHeader) throw new CodeError("transport");
      headers.append(name, v);
    }
    return headers;
  }

  async function exchange(req: TransportRequest, headers: Headers): Promise<TransportResponse> {
    const ctl = new AbortController();
    inflight.add(ctl);
    try {
      const blob = isPasteBlob(req);
      const deadline = blob ? Math.max(timeoutMs, PASTE_BLOB_TIMEOUT_MS) : timeoutMs;
      return await exchangeWith(req, headers, AbortSignal.any([AbortSignal.timeout(deadline), ctl.signal]), blob ? Math.max(maxBody, MAX_PASTE_BLOB_BYTES) : maxBody);
    } finally {
      inflight.delete(ctl);
    }
  }

  async function exchangeWith(req: TransportRequest, headers: Headers, signal: AbortSignal, cap: number): Promise<TransportResponse> {
    const nonce = d.nonce();
    headers.set(d.nonceHeader, nonce);
    let res: Response;
    try {
      res = await d.fetch(d.apiBase + req.path, {
        method: req.method,
        headers,
        body: req.body === null ? null : (req.body as BodyInit),
        credentials: "omit",
        cache: "no-store",
        redirect: "error",
        referrerPolicy: "no-referrer",
        mode: "cors",
        signal,
      });
    } catch {
      throw new CodeError("transport");
    }
    const v = pinned ? await d.verdict(nonce) : "ok";
    if (v !== "ok") {
      void res.body?.cancel().catch(() => undefined);
      identityFailure = v === "mismatch" ? "server_identity" : "server_unverified";
      throw new CodeError(identityFailure);
    }
    lastVerified = d.now();
    let body: Uint8Array;
    try {
      body = await readCapped(res, cap);
    } catch {
      throw new CodeError("transport");
    }
    const out: Array<[string, string]> = [];
    res.headers.forEach((value, key) => out.push([key.toLowerCase(), value]));
    return { status: res.status, headers: out, body };
  }

  async function probe(): Promise<void> {
    const meta: TransportRequest = { method: "GET", path: "/v1/meta", headers: [], body: null };
    const r = await exchange(meta, check(meta));
    if (r.status !== 200) throw new CodeError("transport");
  }

  async function ensureVerified(): Promise<void> {
    if (d.now() - lastVerified < verifiedFor) return;
    if (!probing) {
      probing = probe().finally(() => {
        probing = null;
      });
    }
    await probing;
  }

  return {
    async send(req) {
      const headers = check(req);
      const isMeta = req.method === "GET" && req.path.split("?")[0] === "/v1/meta";
      if (!isMeta && pinned) await ensureVerified();
      return exchange(req, headers);
    },
    reset() {
      lastVerified = -Infinity;
    },
    abortAll() {
      for (const c of inflight) c.abort();
      inflight.clear();
    },
    takeIdentityFailure() {
      const f = identityFailure;
      identityFailure = null;
      return f;
    },
  };
}
