// The viewer's paste socket (D72; api.md §18.5; paste.md §3, §14): one WebSocket to
// `wss://<own host>/v1/ws` while the page is signed in, nudges only (no paste content, id, size or
// device ever travels on it). Pure apart from the injected socket, timers and clock, so node:test
// runs it (test/unit/paste-socket.test.ts).
//
// - **Auth:** the browser sends the `__Host-pvault` cookie on the upgrade (api §18.5 step 4, web
//   viewer); the page sends no `auth` message (it never holds a token). The server answers `ready`.
// - **Token refresh:** the page can't present a refreshed cookie on an open socket, so it
//   **reconnects after each token refresh** (`restart()`, api §18.5 "Session binding", paste §3).
// - **Close codes:** `4403` = the session is gone (`onSessionGone`); `4401` = the token's TTL passed:
//   refresh, then reconnect; anything else (`1013` included) is a drop: reconnect with back-off.
// - **Liveness (§14):** no frame for 90 s → dropped and reconnected (the server's `{"t":"alive"}`
//   every 30 s keeps a quiet socket alive); back-off 1 s → 30 s, ±20 % jitter, never under 1 s; the
//   back-off resets only after a socket lived 60 s.
// - **Fallback (§3):** while the socket isn't live (not yet `ready`, refused by a proxy, dropped), the
//   page polls `GET /v1/pastes` every 15 s (`onPoll`); polling stops once a socket is `ready`.

/** A server message, as `parseWsMessage` (pvault-wasm) gives it. */
export type WsEvent =
  | { readonly t: "ready"; readonly seq: number; readonly token_expires_at: number }
  | { readonly t: "paste"; readonly seq: number }
  | { readonly t: "vault" }
  | { readonly t: "alive" }
  | { readonly t: "ignored" };

/** The bits of a browser WebSocket the client uses. */
export interface SocketLike {
  close(code?: number): void;
  onOpen(fn: () => void): void;
  onMessage(fn: (data: unknown) => void): void;
  onClose(fn: (code: number) => void): void;
}

export interface PasteSocketDeps {
  readonly open: () => SocketLike;
  readonly parse: (frame: string) => WsEvent;
  /** `ready`, `paste` and `vault` (never `alive` / `ignored`). */
  readonly onEvent: (e: WsEvent) => void;
  /** `4403`: the session ended or was revoked (the sign-in path). */
  readonly onSessionGone: () => void;
  /** Refreshes the session token (a `4401` close). */
  readonly refresh: () => Promise<void>;
  /** The 15 s fallback poll, while no socket is live. */
  readonly onPoll: () => void;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  readonly now: () => number;
  /** Uniform in [0, 1). */
  readonly random: () => number;
}

export const CLOSE_NORMAL = 1000;
export const CLOSE_TRY_LATER = 1013;
export const CLOSE_TOKEN_EXPIRED = 4401;
export const CLOSE_NOT_ALLOWED = 4403;
/** Our own close when no frame came for READ_DEADLINE_MS. */
export const CLOSE_STALE = 4000;

export const READ_DEADLINE_MS = 90_000;
export const ALIVE_RESET_MS = 60_000;
export const BACKOFF_MIN_MS = 1_000;
export const BACKOFF_MAX_MS = 30_000;
/** The fallback poll (§3). */
export const POLL_MS = 15_000;

/** The delay before reconnect number `attempt` (0-based): 1 s · 2^n up to 30 s, ±20 %, at least 1 s. */
export function backoffMs(attempt: number, random: number): number {
  const base = Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** Math.min(attempt, 10));
  return Math.max(BACKOFF_MIN_MS, Math.round(base * (0.8 + 0.4 * random)));
}

type Phase = "idle" | "connecting" | "open" | "ready";

export class PasteSocket {
  private sock: SocketLike | null = null;
  private phase: Phase = "idle";
  private running = false;
  private attempt = 0;
  private openedAt: number | null = null;
  private readTimer: unknown = null;
  private retryTimer: unknown = null;
  private pollTimer: unknown = null;
  /** Bumped for every socket, so events of an old one are ignored. */
  private gen = 0;
  /** How many sockets were opened (tests and the e2e count reconnects with it). */
  opened = 0;

  constructor(private readonly d: PasteSocketDeps) {}

  /** Connected and authenticated (`ready` seen on this socket). */
  get live(): boolean {
    return this.phase === "ready";
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.attempt = 0;
    this.armPoll();
    this.connect();
  }

  /** Closes the socket, stops reconnecting and polling (lock, sign-out, leaving the page). */
  stop(): void {
    this.running = false;
    this.drop(CLOSE_NORMAL);
    this.clear("retryTimer");
    this.clear("pollTimer");
  }

  /**
   * After a token refresh (api §18.5: the viewer can't re-auth an open socket): close this socket and
   * open a new one (its upgrade carries the refreshed cookie) after the 1 s minimum of §14; a pending
   * back-off wait is replaced by that.
   */
  restart(): void {
    if (!this.running) return;
    this.drop(CLOSE_NORMAL);
    this.clear("retryTimer");
    this.retryTimer = this.d.setTimer(() => {
      this.retryTimer = null;
      this.connect();
    }, BACKOFF_MIN_MS);
  }

  private clear(k: "readTimer" | "retryTimer" | "pollTimer"): void {
    if (this[k] !== null) this.d.clearTimer(this[k]);
    this[k] = null;
  }

  private drop(code: number): void {
    this.gen++;
    this.clear("readTimer");
    const s = this.sock;
    this.sock = null;
    this.phase = "idle";
    this.openedAt = null;
    if (s) {
      try {
        s.close(code);
      } catch {
        // Already closed.
      }
    }
  }

  /** The fallback poll runs every 15 s; each tick polls only while no socket is live. */
  private armPoll(): void {
    if (this.pollTimer !== null || !this.running) return;
    this.pollTimer = this.d.setTimer(() => {
      this.pollTimer = null;
      if (!this.running) return;
      if (!this.live) this.d.onPoll();
      this.armPoll();
    }, POLL_MS);
  }

  private connect(): void {
    if (!this.running) return;
    // Never two sockets: whatever is still open goes first (review M3).
    if (this.sock !== null) this.drop(CLOSE_NORMAL);
    const gen = ++this.gen;
    let s: SocketLike;
    try {
      s = this.d.open();
    } catch {
      this.retry(false);
      return;
    }
    this.opened++;
    this.sock = s;
    this.phase = "connecting";
    // A handshake that hangs is dropped by the same 90 s deadline (review L4).
    this.armRead(gen);
    s.onOpen(() => {
      if (gen !== this.gen) return;
      this.openedAt = this.d.now();
      this.phase = "open";
      this.armRead(gen);
    });
    s.onMessage((data) => {
      if (gen !== this.gen) return;
      this.armRead(gen);
      if (typeof data !== "string" || data.length > 4096) return;
      this.onFrame(this.d.parse(data));
    });
    s.onClose((code) => {
      if (gen !== this.gen) return;
      this.onClosed(code);
    });
  }

  private armRead(gen: number): void {
    this.clear("readTimer");
    this.readTimer = this.d.setTimer(() => {
      if (gen !== this.gen) return;
      this.readTimer = null;
      this.dropAndRetry(CLOSE_STALE);
    }, READ_DEADLINE_MS);
  }

  private onFrame(e: WsEvent): void {
    if (e.t === "ignored" || e.t === "alive") return;
    if (e.t === "ready") this.phase = "ready";
    else if (this.phase !== "ready") return; // nothing comes before `ready` (api §18.5)
    this.d.onEvent(e);
  }

  private lived(): boolean {
    return this.openedAt !== null && this.d.now() - this.openedAt >= ALIVE_RESET_MS;
  }

  private onClosed(code: number): void {
    const lived = this.lived();
    this.drop(CLOSE_NORMAL);
    if (!this.running) return;
    if (code === CLOSE_NOT_ALLOWED) {
      this.stop();
      this.d.onSessionGone();
      return;
    }
    if (code === CLOSE_TOKEN_EXPIRED) {
      if (lived) this.attempt = 0;
      // After the refresh, reconnect only if nothing else did meanwhile (a restart, review M3).
      const gen = this.gen;
      void this.d
        .refresh()
        .catch(() => undefined)
        .then(() => {
          if (this.gen === gen && this.sock === null && this.retryTimer === null) this.retry(false);
        });
      return;
    }
    this.retry(lived);
  }

  private dropAndRetry(code: number): void {
    const lived = this.lived();
    this.drop(code);
    this.retry(lived);
  }

  private retry(lived: boolean): void {
    if (!this.running) return;
    if (lived) this.attempt = 0;
    const wait = backoffMs(this.attempt, this.d.random());
    this.attempt++;
    this.clear("retryTimer");
    this.retryTimer = this.d.setTimer(() => {
      this.retryTimer = null;
      this.connect();
    }, wait);
  }
}

/** `parseWsMessage`'s JSON as a WsEvent; anything unexpected is `ignored`. */
export function parseWsEvent(json: string): WsEvent {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return { t: "ignored" };
  }
  if (typeof v !== "object" || v === null) return { t: "ignored" };
  const o = v as Record<string, unknown>;
  const n = (x: unknown): x is number => typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
  if (o["t"] === "ready" && n(o["seq"]) && typeof o["token_expires_at"] === "number") return { t: "ready", seq: o["seq"], token_expires_at: o["token_expires_at"] };
  if (o["t"] === "paste" && n(o["seq"])) return { t: "paste", seq: o["seq"] };
  if (o["t"] === "vault") return { t: "vault" };
  if (o["t"] === "alive") return { t: "alive" };
  return { t: "ignored" };
}
