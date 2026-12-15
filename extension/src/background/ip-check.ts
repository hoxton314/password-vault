// Server identity check (api.md §2 "Server identity pinning", BRIEF-P4 decision 5). MV3 `fetch` can't
// pin an IP, so the service worker watches `webRequest` for the extension's own API requests:
//
// - The transport (src/offscreen/transport.ts) adds a random `Pvault-Req-Nonce` header to every API
//   request. `onSendHeaders` maps the browser's requestId to that nonce; `onResponseStarted` carries
//   the server `ip`. The transport asks for the verdict of its nonce before it hands the response to
//   the core, so no response from an unexpected IP is ever processed.
// - Before the first request that carries an `AuthKey`, token or ceremony (and again whenever the last
//   verified response is older than a few seconds, i.e. the connection may be new), the transport
//   sends `GET /v1/meta` and requires an `ok` verdict for it.
// - Any response to our own API requests from another IP calls `onMismatch` (the service worker locks
//   and raises an alert), whether or not anyone waits for its verdict.
//
// Best effort, as the spec says: the check is after the fact per connection, not a pin (api.md §10).
//
// Only with a pin (api.md §21.3): a build whose deployment profile has no server address
// (`pinned: false`, PVAULT_ROUTE_CHECK=none) relies on DNS + Web PKI. Then nothing is a mismatch and
// every verdict is `ok` at once: the browser's TLS check is the server identity check.
// Pure apart from the timer functions it is given.

export type Verdict = "ok" | "mismatch" | "no_ip" | "failed" | "unseen";

/** Canonical text of an IPv4 or IPv6 address, or null. IPv4-mapped IPv6 becomes IPv4. */
export function canonicalIp(raw: string): string | null {
  let s = raw.trim().toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  if (s.includes(":")) return canonicalV6(s);
  return canonicalV4(s);
}

function canonicalV4(s: string): string | null {
  const parts = s.split(".");
  if (parts.length !== 4) return null;
  const out: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out.push(n);
  }
  return out.join(".");
}

function canonicalV6(s: string): string | null {
  let tail: number[] = [];
  const lastColon = s.lastIndexOf(":");
  if (s.slice(lastColon + 1).includes(".")) {
    const v4 = canonicalV4(s.slice(lastColon + 1));
    if (v4 === null) return null;
    const o = v4.split(".").map(Number) as [number, number, number, number];
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    s = s.slice(0, lastColon + 1);
    if (!s.endsWith("::")) s = s.slice(0, -1);
  }
  const need = 8 - tail.length;
  const halves = s.split("::");
  if (halves.length > 2) return null;
  const parse = (h: string): number[] | null => {
    if (h === "") return [];
    const out: number[] = [];
    for (const g of h.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(parseInt(g, 16));
    }
    return out;
  };
  const head = parse(halves[0]!);
  const back = halves.length === 2 ? parse(halves[1]!) : [];
  if (head === null || back === null) return null;
  let groups: number[];
  if (halves.length === 2) {
    const fill = need - head.length - back.length;
    if (fill < 1) return null;
    groups = [...head, ...new Array<number>(fill).fill(0), ...back];
  } else {
    if (head.length !== need) return null;
    groups = head;
  }
  groups = [...groups, ...tail];
  // IPv4-mapped (::ffff:a.b.c.d) is the IPv4 address.
  if (groups.slice(0, 5).every((g) => g === 0) && groups[5] === 0xffff) {
    const a = groups[6]!;
    const b = groups[7]!;
    return `${a >> 8}.${a & 255}.${b >> 8}.${b & 255}`;
  }
  return groups.map((g) => g.toString(16)).join(":");
}

export interface IpGateOptions {
  /** IPs the API may answer from (BuildConfig.expectedIps). */
  readonly expectedIps: readonly string[];
  /** Whether the server's address is pinned (BuildConfig.pinned; default true). `false`: no `ip`
   *  check (api.md §21.3); `expectedIps` must then be empty. */
  readonly pinned?: boolean;
  /** `chrome-extension://<id>`: only requests the extension itself made are checked. */
  readonly ownOrigin: string;
  /** The API origin (BuildConfig.apiBase). */
  readonly apiOrigin: string;
  /** Lower-case request header carrying the nonce. */
  readonly nonceHeader: string;
  /** Called for every own API response from an unexpected IP. */
  readonly onMismatch: (ip: string | undefined) => void;
  readonly setTimer?: (fn: () => void, ms: number) => unknown;
  readonly clearTimer?: (t: unknown) => void;
}

interface Waiter {
  resolve: (v: Verdict) => void;
  timer: unknown;
}

const MAX_TRACKED = 512;

/** Correlates webRequest events with transport nonces and decides each response's verdict. */
export class IpGate {
  private readonly expected: ReadonlySet<string>;
  /** False: DNS + Web PKI only, no `ip` check (api.md §21.3). */
  readonly pinned: boolean;
  private readonly nonceByRequest = new Map<string, string>();
  private readonly results = new Map<string, Verdict>();
  private readonly waiters = new Map<string, Waiter>();
  private readonly setTimer: (fn: () => void, ms: number) => unknown;
  private readonly clearTimer: (t: unknown) => void;

  constructor(private readonly o: IpGateOptions) {
    const ips = o.expectedIps.map(canonicalIp);
    if (ips.some((x) => x === null)) throw new Error("bad_expected_ip");
    this.pinned = o.pinned ?? true;
    // A pin with no address would refuse every response; no pin with addresses would ignore them.
    if (this.pinned !== ips.length > 0) throw new Error("bad_expected_ip");
    this.expected = new Set(ips as string[]);
    this.setTimer = o.setTimer ?? ((fn, ms) => setTimeout(fn, ms));
    this.clearTimer = o.clearTimer ?? ((t) => clearTimeout(t as ReturnType<typeof setTimeout>));
  }

  /** Whether `ip` is one of the expected server IPs. */
  isExpected(ip: string | undefined): boolean {
    if (ip === undefined) return false;
    const c = canonicalIp(ip);
    return c !== null && this.expected.has(c);
  }

  /** The API origin as a WebSocket origin (`https:` → `wss:`, `http:` → `ws:`). */
  private get wsOrigin(): string {
    return this.o.apiOrigin.replace(/^http/, "ws");
  }

  private ours(url: string, initiator: string | undefined): boolean {
    if (initiator !== this.o.ownOrigin) return false;
    try {
      const o = new URL(url).origin;
      return o === this.o.apiOrigin || o === this.wsOrigin;
    } catch {
      return false;
    }
  }

  /**
   * D72, api.md §18.6: the paste socket's handshake (`wss://…/v1/ws?n=<nonce>`) can't carry the nonce
   * header, so its nonce comes from the URL; only for our own socket path.
   */
  private wsNonce(url: string): string | null {
    try {
      const u = new URL(url);
      if (u.origin !== this.wsOrigin || u.pathname !== "/v1/ws") return null;
      const n = u.searchParams.get("n");
      return n !== null && /^[A-Za-z0-9_-]{16,32}$/.test(n) && [...u.searchParams.keys()].length === 1 ? n : null;
    } catch {
      return null;
    }
  }

  onSendHeaders(d: { requestId: string; url: string; initiator: string | undefined; headers: ReadonlyArray<readonly [string, string]> }): void {
    if (!this.ours(d.url, d.initiator)) return;
    const h = d.headers.find(([k]) => k === this.o.nonceHeader);
    const nonce = h ? h[1] : this.wsNonce(d.url);
    if (nonce === null) return;
    remember(this.nonceByRequest, d.requestId, nonce);
  }

  /**
   * `onCompleted` also carries the `ip`: the verdict for a request whose `onResponseStarted` didn't
   * come (WebSocket handshakes, api.md §18.6). A request already decided is left alone.
   */
  onCompleted(d: { requestId: string; url: string; initiator: string | undefined; ip: string | undefined; fromCache: boolean }): void {
    if (!this.nonceByRequest.has(d.requestId)) return;
    this.decide(d);
  }

  onResponseStarted(d: { requestId: string; url: string; initiator: string | undefined; ip: string | undefined; fromCache: boolean }): void {
    // A WebSocket handshake without an `ip` here may still get one in `onCompleted`.
    if (d.ip === undefined && this.wsNonce(d.url) !== null) return;
    this.decide(d);
  }

  private decide(d: { requestId: string; url: string; initiator: string | undefined; ip: string | undefined; fromCache: boolean }): void {
    if (!this.ours(d.url, d.initiator)) return;
    let v: Verdict;
    if (!this.pinned) {
      v = "ok";
    } else if (d.ip === undefined || d.fromCache) {
      v = "no_ip";
    } else if (this.isExpected(d.ip)) {
      v = "ok";
    } else {
      v = "mismatch";
      this.o.onMismatch(d.ip);
    }
    this.settle(d.requestId, v);
  }

  onError(requestId: string): void {
    this.settle(requestId, "failed");
  }

  private settle(requestId: string, v: Verdict): void {
    const nonce = this.nonceByRequest.get(requestId);
    this.nonceByRequest.delete(requestId);
    if (nonce === undefined) return;
    const w = this.waiters.get(nonce);
    if (w) {
      this.waiters.delete(nonce);
      this.clearTimer(w.timer);
      w.resolve(v);
    } else {
      remember(this.results, nonce, v);
    }
  }

  /** The verdict for a nonce; waits up to `timeoutMs` for the events, then `unseen`. One-shot. */
  verdict(nonce: string, timeoutMs: number): Promise<Verdict> {
    // No pin: nothing to wait for (api.md §21.3).
    if (!this.pinned) {
      this.results.delete(nonce);
      return Promise.resolve("ok");
    }
    const v = this.results.get(nonce);
    if (v !== undefined) {
      this.results.delete(nonce);
      return Promise.resolve(v);
    }
    if (this.waiters.has(nonce)) return Promise.resolve("unseen");
    return new Promise((resolve) => {
      const timer = this.setTimer(() => {
        this.waiters.delete(nonce);
        resolve("unseen");
      }, timeoutMs);
      this.waiters.set(nonce, { resolve, timer });
    });
  }
}

function remember<V>(m: Map<string, V>, k: string, v: V): void {
  m.set(k, v);
  if (m.size > MAX_TRACKED) {
    const first = m.keys().next();
    if (!first.done) m.delete(first.value);
  }
}
