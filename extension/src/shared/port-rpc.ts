// Request/response over a runtime port, in both directions. Used between the service worker and the
// offscreen document (the vault RPC). Pure: takes a port-like object, so tests use a fake pair.

import { isErrorCode } from "./messages.js";
import { hasExactly, isInt, isObj, isStr } from "./validate.js";

export interface PortLike {
  post(message: unknown): void;
  onMessage(fn: (message: unknown) => void): void;
  onDisconnect(fn: (error: string | undefined) => void): void;
}

export type RpcHandler = (params: unknown) => Promise<unknown>;

/** An error whose message is a stable snake_case code, safe to send across. */
export class CodeError extends Error {
  constructor(public readonly code: string) {
    super(code);
  }
}

/** The code of any thrown value: our codes and the WASM binding's codes pass, anything else is `internal`. */
export function errorCode(e: unknown): string {
  if (e instanceof CodeError) return e.code;
  if (e instanceof Error && isErrorCode(e.message)) return e.message;
  return "internal";
}

type Pending = { resolve: (v: unknown) => void; reject: (e: Error) => void; timer: ReturnType<typeof setTimeout> };

export class PortRpc {
  private nextId = 1;
  private readonly pending = new Map<number, Pending>();
  private closed = false;

  constructor(
    private readonly port: PortLike,
    private readonly handlers: Readonly<Record<string, RpcHandler>>,
  ) {
    port.onMessage((m) => this.receive(m));
    port.onDisconnect(() => this.close());
  }

  get isClosed(): boolean {
    return this.closed;
  }

  /** Calls `method` on the other end. Rejects with a CodeError (`disconnected`, `timeout`, or the remote code). */
  call(method: string, params: unknown, timeoutMs = 120_000): Promise<unknown> {
    if (this.closed) return Promise.reject(new CodeError("disconnected"));
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new CodeError("timeout"));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.port.post({ kind: "req", id, method, params });
    });
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    for (const p of this.pending.values()) {
      clearTimeout(p.timer);
      p.reject(new CodeError("disconnected"));
    }
    this.pending.clear();
  }

  private receive(m: unknown): void {
    if (this.closed || !isObj(m)) return;
    if (m["kind"] === "req" && hasExactly(m, ["kind", "id", "method", "params"]) && isInt(m["id"], 1) && isStr(m["method"], 64)) {
      const id = m["id"];
      const handler = Object.hasOwn(this.handlers, m["method"]) ? this.handlers[m["method"]] : undefined;
      if (!handler) {
        this.port.post({ kind: "res", id, ok: false, error: "unknown_method" });
        return;
      }
      handler(m["params"]).then(
        (result) => {
          if (!this.closed) this.port.post({ kind: "res", id, ok: true, result });
        },
        (e: unknown) => {
          if (!this.closed) this.port.post({ kind: "res", id, ok: false, error: errorCode(e) });
        },
      );
      return;
    }
    if (m["kind"] === "res" && isInt(m["id"], 1)) {
      const p = this.pending.get(m["id"]);
      if (!p) return;
      this.pending.delete(m["id"]);
      clearTimeout(p.timer);
      if (m["ok"] === true) p.resolve(m["result"]);
      else p.reject(new CodeError(isErrorCode(m["error"]) ? m["error"] : "internal"));
    }
  }
}
