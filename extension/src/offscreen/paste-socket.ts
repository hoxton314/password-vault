// The paste socket of the standalone extension (D72; api.md §18.5, §18.6; paste.md §3, §14): one
// WebSocket to `/v1/ws` while unlocked, nudges only (no content ever travels on it). Runs in the
// offscreen document. Pure apart from the injected socket, verdict, timers and clock.
//
// - **Server identity (§18.6):** a fresh nonce goes in the URL (`?n=`); the service worker maps the
//   `webRequest` handshake to it and answers the IP verdict. The token (`auth` message) is sent only
//   after an `ok` verdict. `mismatch` closes the socket (the worker has locked and alerted); `no_ip` or
//   `unseen` (the browser didn't report the handshake's IP) closes it and switches to polling for the
//   rest of the unlock (`onFallback`). `failed` is a network drop.
// - **Close codes:** `4403` = the session is gone (`onSessionGone`, the sign-in path); `4401` = the
//   token expired: refresh, then reconnect; anything else (`1013` included) is a drop: reconnect with
//   back-off.
// - **Liveness (§14):** a socket with no frame for 90 s is dropped and reconnected; the server's
//   `{"t":"alive"}` with every ping (api §18.5) keeps a quiet socket within that deadline. Back-off 1 s → 30 s
//   with ±20 % jitter; a reconnect always waits ≥ 1 s; the back-off resets only after a socket lived
//   60 s.
// - **Re-auth:** the `ready` answer carries the token's expiry; a minute before it the token is
//   refreshed and the new `auth` is sent on the open socket (bearer clients, §3).

import type { Verdict } from "../background/ip-check.js";

/** A server message, as `parseWsMessage` (pvault-wasm) gives it. */
export type WsEvent =
  | { readonly t: "ready"; readonly seq: number; readonly token_expires_at: number }
  | { readonly t: "paste"; readonly seq: number }
  | { readonly t: "vault" }
  /** Sent with every server ping (api §18.5): only keeps the read deadline from firing. */
  | { readonly t: "alive" }
  | { readonly t: "ignored" };

/** The bits of a browser WebSocket the client uses. */
export interface SocketLike {
  send(data: string): void;
  close(code?: number): void;
  onOpen(fn: () => void): void;
  onMessage(fn: (data: unknown) => void): void;
  onClose(fn: (code: number) => void): void;
}

export interface PasteSocketDeps {
  /** `wss://<api host>/v1/ws?n=<nonce>`. */
  readonly url: (nonce: string) => string;
  readonly open: (url: string) => SocketLike;
  readonly nonce: () => string;
  /** The worker's IP verdict for the handshake that carried `nonce`. */
  readonly verdict: (nonce: string) => Promise<Verdict>;
  /**
   * The `auth` message for the current token (a secret; never logged), waiting at most `maxWaitMs`
   * for the session to be free.
   */
  readonly authMessage: (maxWaitMs: number) => Promise<string>;
  /** Refreshes the session token when due (api §4.8). */
  readonly refresh: () => Promise<void>;
  readonly parse: (frame: string) => WsEvent;
  readonly onEvent: (e: WsEvent) => void;
  /** The browser gave no IP for the handshake: poll instead (§18.6). */
  readonly onFallback: () => void;
  /** `4403`: the session ended or was revoked. */
  readonly onSessionGone: () => void;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
  readonly now: () => number;
  /** Uniform in [0, 1). */
  readonly random: () => number;
}

export const CLOSE_TRY_LATER = 1013;
export const CLOSE_TOKEN_EXPIRED = 4401;
export const CLOSE_NOT_ALLOWED = 4403;
/** Our own close when no frame came for READ_DEADLINE_MS (a code applications may use). */
export const CLOSE_STALE = 4000;

/** No frame for this long: the socket is dropped (§14). */
export const READ_DEADLINE_MS = 90_000;
/** A socket that lived this long resets the back-off (§14). */
export const ALIVE_RESET_MS = 60_000;
export const BACKOFF_MIN_MS = 1_000;
export const BACKOFF_MAX_MS = 30_000;
/** The token is refreshed and re-sent this long before it expires. */
export const REAUTH_MARGIN_MS = 60_000;
/** The first `auth` goes out within this of the socket opening (the server allows 10 s). */
export const AUTH_BUDGET_MS = 8_000;
/** A re-auth waits at most this long for the session. */
const REAUTH_WAIT_MS = 5_000;
/** Re-auth never sooner than this after a `ready` (the server allows one per 5 s). */
const REAUTH_MIN_MS = 5_000;

/** The delay before reconnect number `attempt` (0-based): 1 s · 2^n up to 30 s, ±20 %, at least 1 s. */
export function backoffMs(attempt: number, random: number): number {
  const base = Math.min(BACKOFF_MAX_MS, BACKOFF_MIN_MS * 2 ** Math.min(attempt, 10));
  const jittered = base * (0.8 + 0.4 * random);
  return Math.max(BACKOFF_MIN_MS, Math.round(jittered));
}

type Phase = "idle" | "connecting" | "verifying" | "authenticating" | "ready";

export class PasteSocket {
  private sock: SocketLike | null = null;
  private phase: Phase = "idle";
  private running = false;
  private attempt = 0;
  private openedAt: number | null = null;
  private readTimer: unknown = null;
  private retryTimer: unknown = null;
  private reauthTimer: unknown = null;
  /** Bumped for every socket, so events of an old one are ignored. */
  private gen = 0;

  constructor(private readonly d: PasteSocketDeps) {}

  /** Connected and authenticated (`ready` seen on this socket). */
  get live(): boolean {
    return this.phase === "ready";
  }

  start(): void {
    if (this.running) return;
    this.running = true;
    this.attempt = 0;
    this.connect();
  }

  /** Closes the socket and stops reconnecting (lock, fallback). */
  stop(): void {
    this.running = false;
    this.drop(1000);
    this.clear("retryTimer");
  }

  private clear(k: "readTimer" | "retryTimer" | "reauthTimer"): void {
    if (this[k] !== null) this.d.clearTimer(this[k]);
    this[k] = null;
  }

  /** Closes the current socket (if any) without scheduling anything. */
  private drop(code: number): void {
    this.gen++;
    this.clear("readTimer");
    this.clear("reauthTimer");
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

  private connect(): void {
    if (!this.running) return;
    const gen = ++this.gen;
    const nonce = this.d.nonce();
    let s: SocketLike;
    try {
      s = this.d.open(this.d.url(nonce));
    } catch {
      this.retry(false);
      return;
    }
    this.sock = s;
    this.phase = "connecting";
    s.onOpen(() => {
      if (gen !== this.gen) return;
      this.openedAt = this.d.now();
      this.phase = "verifying";
      this.armRead(gen);
      void this.afterOpen(gen, nonce);
    });
    s.onMessage((data) => {
      if (gen !== this.gen) return;
      this.armRead(gen);
      if (typeof data !== "string" || data.length > 4096) return;
      this.onFrame(gen, this.d.parse(data));
    });
    s.onClose((code) => {
      if (gen !== this.gen) return;
      this.onClosed(code);
    });
  }

  private async afterOpen(gen: number, nonce: string): Promise<void> {
    let v: Verdict;
    try {
      v = await this.d.verdict(nonce);
    } catch {
      v = "unseen";
    }
    if (gen !== this.gen) return;
    if (v === "ok") {
      try {
        await this.sendAuth(gen);
      } catch {
        if (gen === this.gen) this.dropAndRetry();
      }
      return;
    }
    if (v === "failed") {
      this.dropAndRetry();
      return;
    }
    // `mismatch`: the worker locks and alerts; `no_ip` / `unseen`: no verdict for sockets here.
    this.running = false;
    this.drop(1000);
    if (v !== "mismatch") this.d.onFallback();
  }

  private async sendAuth(gen: number): Promise<void> {
    // The server waits 10 s for the first `auth` after the upgrade: the verdict and the session's wait
    // together stay within AUTH_BUDGET_MS of the open (review fix).
    const spent = this.openedAt === null ? 0 : this.d.now() - this.openedAt;
    const budget = this.phase === "verifying" ? AUTH_BUDGET_MS - spent : REAUTH_WAIT_MS;
    if (budget <= 0) throw new Error("auth_budget");
    const msg = await this.d.authMessage(budget);
    if (gen !== this.gen || !this.sock) return;
    if (this.phase === "verifying") this.phase = "authenticating";
    this.sock.send(msg);
  }

  private armRead(gen: number): void {
    this.clear("readTimer");
    this.readTimer = this.d.setTimer(() => {
      if (gen !== this.gen) return;
      this.readTimer = null;
      this.dropAndRetry(CLOSE_STALE);
    }, READ_DEADLINE_MS);
  }

  private onFrame(gen: number, e: WsEvent): void {
    // `alive` (api §18.5) did its job when it re-armed the read deadline (any frame does).
    if (e.t === "ignored" || e.t === "alive") return;
    if (e.t === "ready") {
      this.phase = "ready";
      this.scheduleReauth(gen, e.token_expires_at);
    } else if (this.phase !== "ready") {
      // Nothing comes before `ready` (api §18.5).
      return;
    }
    this.d.onEvent(e);
  }

  private scheduleReauth(gen: number, expiresAt: number): void {
    this.clear("reauthTimer");
    const wait = Math.max(REAUTH_MIN_MS, expiresAt - REAUTH_MARGIN_MS - this.d.now());
    this.reauthTimer = this.d.setTimer(() => {
      this.reauthTimer = null;
      if (gen !== this.gen) return;
      void (async () => {
        try {
          await this.d.refresh();
          await this.sendAuth(gen);
        } catch {
          // The token runs out; the server closes with 4401 and we refresh then.
        }
      })();
    }, wait);
  }

  private onClosed(code: number): void {
    const lived = this.openedAt !== null && this.d.now() - this.openedAt >= ALIVE_RESET_MS;
    this.drop(1000);
    if (!this.running) return;
    if (code === CLOSE_NOT_ALLOWED) {
      this.running = false;
      this.d.onSessionGone();
      return;
    }
    if (code === CLOSE_TOKEN_EXPIRED) {
      if (lived) this.attempt = 0;
      void this.d
        .refresh()
        .catch(() => undefined)
        .then(() => this.retry(false));
      return;
    }
    this.retry(lived);
  }

  private dropAndRetry(code = 1000): void {
    const lived = this.openedAt !== null && this.d.now() - this.openedAt >= ALIVE_RESET_MS;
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
  const n = (x: unknown): x is number => typeof x === "number" && Number.isInteger(x) && x >= 0;
  if (o["t"] === "ready" && n(o["seq"]) && typeof o["token_expires_at"] === "number") return { t: "ready", seq: o["seq"], token_expires_at: o["token_expires_at"] };
  if (o["t"] === "paste" && n(o["seq"])) return { t: "paste", seq: o["seq"] };
  if (o["t"] === "vault") return { t: "vault" };
  if (o["t"] === "alive") return { t: "alive" };
  return { t: "ignored" };
}

/** A browser WebSocket as a SocketLike (text frames only). */
export function browserSocket(ws: WebSocket): SocketLike {
  ws.binaryType = "arraybuffer";
  return {
    send: (data) => ws.send(data),
    close: (code) => ws.close(code),
    onOpen: (fn) => ws.addEventListener("open", () => fn()),
    onMessage: (fn) => ws.addEventListener("message", (e) => fn(e.data)),
    onClose: (fn) => ws.addEventListener("close", (e) => fn(e.code)),
  };
}
