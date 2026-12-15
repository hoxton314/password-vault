// Follows the Linux daemon's lock over native messaging (TM-R47, BRIEF-P4 decision 2). Pure: the
// service worker passes the port and timer functions in.
//
// Protocol (crates/pvault-nm-host/src/lib.rs, version 1): we send `{"type":"hello","id":1,"protocol":1}`
// first; the host answers `welcome`, then pushes events. We lock on the `locked` event, whatever its
// reason. `daemon_unavailable` does **not** lock: the extension has its own session with the server
// and its own lock timers, and the daemon going away (not installed, restarted, crashed) says nothing
// about the screen. SPEC-DEVIATION: pvault-nm-host's doc says "the extension must wipe its session on
// either"; decision for Phase 4 (orchestrator) is to lock on `locked` only, recorded for the spec.
//
// A missing host (Windows, other machines, not installed) is normal and silent: we retry rarely. The
// port is only open while the extension is unlocked (nothing to lock otherwise), which also lets the
// service worker sleep while locked.
//
// Standalone mode only. Paired mode (D65) uses the mutually authenticated protocol-2 session in
// native-session.ts instead. Here (review P4B-9) the channel is unauthenticated, so it is only a hint. A
// fake host can lock us (DoS) or stay silent, which turns the screen-lock follow off. `following` says
// whether a host answered `welcome` with protocol 1, and the popup shows it ("Lock follows the Linux
// session: connected / not connected"), so a silent stub or a missing host is at least visible. Nothing
// but `locked` is ever acted on.

import { NATIVE_PROTOCOL } from "../shared/constants.js";
import { isInt, isObj, isStr } from "../shared/validate.js";

export interface NativePortLike {
  post(message: unknown): void;
  onMessage(fn: (message: unknown) => void): void;
  onDisconnect(fn: (error: string | undefined) => void): void;
  disconnect(): void;
}

export interface NativeLockDeps {
  connect(): NativePortLike;
  /** Lock the extension now. */
  onLock(reason: "daemon_locked"): void;
  /** Call `retry()` after about `ms` (chrome.alarms; at least 30 s in practice). */
  scheduleRetry(ms: number): void;
  cancelRetry(): void;
}

export type NativeEvent =
  | { readonly kind: "welcome"; readonly protocol: number; readonly state: string }
  | { readonly kind: "locked"; readonly reason: string | null }
  | { readonly kind: "unlocked" }
  | { readonly kind: "state"; readonly state: string }
  | { readonly kind: "daemon_unavailable" }
  | { readonly kind: "error"; readonly code: string }
  | { readonly kind: "other" };

/** Classifies one message from the host. Unknown shapes are `other` and ignored. */
export function parseNativeMessage(m: unknown): NativeEvent {
  if (!isObj(m) || !isStr(m["type"], 32)) return { kind: "other" };
  switch (m["type"]) {
    case "welcome":
      return isInt(m["protocol"], 0, 1000) && isStr(m["state"], 64)
        ? { kind: "welcome", protocol: m["protocol"], state: m["state"] }
        : { kind: "other" };
    case "event":
      switch (m["event"]) {
        case "locked":
          return { kind: "locked", reason: isStr(m["reason"], 64) ? m["reason"] : null };
        case "unlocked":
          return { kind: "unlocked" };
        case "state":
          return isStr(m["state"], 64) ? { kind: "state", state: m["state"] } : { kind: "other" };
        case "daemon_unavailable":
          return { kind: "daemon_unavailable" };
        default:
          return { kind: "other" };
      }
    case "error":
      return isStr(m["code"], 64) ? { kind: "error", code: m["code"] } : { kind: "other" };
    default:
      return { kind: "other" };
  }
}

/** Chromium's lastError when the host manifest isn't installed. */
export function isHostMissing(error: string | undefined): boolean {
  return error !== undefined && /not found|forbidden/i.test(error);
}

const BACKOFF_MS = [30_000, 60_000, 120_000, 300_000, 600_000, 1_800_000] as const;
/** A missing host is retried once an hour (it may get installed while the browser runs). */
export const MISSING_HOST_RETRY_MS = 3_600_000;

export function backoffMs(attempt: number, hostMissing: boolean): number {
  if (hostMissing) return MISSING_HOST_RETRY_MS;
  return BACKOFF_MS[Math.min(Math.max(attempt, 0), BACKOFF_MS.length - 1)]!;
}

export class NativeLockFollower {
  private port: NativePortLike | null = null;
  private welcomed = false;
  private active = false;
  private attempt = 0;
  /** Host state from `welcome`/`state` events, for diagnostics only. */
  hostState: string | null = null;

  constructor(private readonly deps: NativeLockDeps) {}

  get connected(): boolean {
    return this.port !== null;
  }

  /** A host answered `welcome` with our protocol version on the open port (P4B-9). */
  get following(): boolean {
    return this.port !== null && this.welcomed;
  }

  /** Start following (on unlock). */
  start(): void {
    if (this.active) return;
    this.active = true;
    this.attempt = 0;
    this.open();
  }

  /** Stop following (on lock): close the port, cancel retries. */
  stop(): void {
    this.active = false;
    this.deps.cancelRetry();
    const p = this.port;
    this.port = null;
    this.welcomed = false;
    this.hostState = null;
    p?.disconnect();
  }

  /** The retry timer fired. */
  retry(): void {
    if (this.active && this.port === null) this.open();
  }

  private open(): void {
    let port: NativePortLike;
    try {
      port = this.deps.connect();
    } catch {
      this.deps.scheduleRetry(backoffMs(this.attempt++, false));
      return;
    }
    this.port = port;
    this.welcomed = false;
    port.onMessage((m) => {
      if (this.port === port) this.handle(parseNativeMessage(m));
    });
    port.onDisconnect((error) => {
      if (this.port !== port) return;
      this.port = null;
      this.welcomed = false;
      this.hostState = null;
      if (!this.active) return;
      this.deps.scheduleRetry(backoffMs(this.attempt++, isHostMissing(error)));
    });
    port.post({ type: "hello", id: 1, protocol: NATIVE_PROTOCOL });
  }

  private handle(e: NativeEvent): void {
    switch (e.kind) {
      case "welcome":
        if (e.protocol !== NATIVE_PROTOCOL) {
          // Another protocol: not a host we know how to follow. Drop it and retry later.
          const p = this.port;
          this.port = null;
          this.welcomed = false;
          p?.disconnect();
          if (this.active) this.deps.scheduleRetry(backoffMs(BACKOFF_MS.length, false));
          return;
        }
        this.attempt = 0;
        this.welcomed = true;
        this.hostState = e.state;
        return;
      case "state":
        this.hostState = e.state;
        return;
      case "locked":
        this.hostState = "locked";
        if (this.active) this.deps.onLock("daemon_locked");
        return;
      case "error":
        // hello refused (version_mismatch, origin_not_allowed, …): drop the port and retry later.
        if (e.code !== "not_implemented" && e.code !== "unsupported") {
          const p = this.port;
          this.port = null;
          this.welcomed = false;
          p?.disconnect();
          if (this.active) this.deps.scheduleRetry(backoffMs(BACKOFF_MS.length, false));
        }
        return;
      default:
        return;
    }
  }
}
