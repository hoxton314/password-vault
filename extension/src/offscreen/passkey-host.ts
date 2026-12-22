// The offscreen document's passkey RPC handlers (PLAN §4 "Passkeys (D5b)", TM-R26): glue between the
// service worker and `VaultSession`'s passkey methods (crates/pvault-wasm/src/client/js/passkey.rs).
// The checks (RP ID against the frame, https, UV, D24) and the authenticator are the core's; this
// file only checks parameter shapes and passes the browser-reported URLs through.

import { bytesToB64 } from "../shared/b64.js";
import { MAX } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isHttpUrl, isObj, isStr, type Obj } from "../shared/validate.js";
import { MAX_ANCESTORS, MAX_OPTIONS_JSON } from "../passkey/protocol.js";
import type { Handler } from "./hibp-pacer.js";

/** The passkey part of the binding's `VaultSession` (wasm-api.ts has the rest). */
export interface PasskeySession {
  passkeyCreatePreflight(optionsJson: string, frameUrl: string, topUrl: string | null, ancestorOrigins: string[]): string;
  passkeyCreatePrepare(
    optionsJson: string,
    frameUrl: string,
    topUrl: string | null,
    ancestorOrigins: string[],
    mp: Uint8Array | null,
    vaultId: string | null,
    requestId: string,
  ): void;
  passkeyCreateCommit(requestId: string): Promise<string>;
  passkeyCreateDiscard(requestId: string): void;
  passkeyGetCandidates(optionsJson: string, frameUrl: string, topUrl: string | null, ancestorOrigins: string[]): string;
  passkeyGet(
    optionsJson: string,
    vaultId: string,
    itemId: string,
    credentialId: string,
    frameUrl: string,
    topUrl: string | null,
    ancestorOrigins: string[],
    mp: Uint8Array | null,
  ): string;
  /** AP-D3: records the last `passkeyGet`'s use (`last_used_at`, at most once per passkey per day). */
  passkeyRecordUse(): Promise<boolean>;
  ensureFresh(): Promise<void>;
  deviceState(): Uint8Array;
}

const enc = new TextEncoder();

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function options(v: unknown): string {
  if (!isStr(v, MAX_OPTIONS_JSON, 2)) throw new CodeError("bad_request");
  return v;
}

function url(v: unknown): string {
  if (!isHttpUrl(v)) throw new CodeError("bad_request");
  return v;
}

function urlOrNull(v: unknown): string | null {
  return v === null ? null : url(v);
}

function ancestors(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > MAX_ANCESTORS || !v.every((x: unknown) => isStr(x, 2048))) throw new CodeError("bad_request");
  return [...(v as string[])];
}

function requestId(v: unknown): string {
  if (!isStr(v, 64, 32) || !/^[0-9a-f]+$/.test(v)) throw new CodeError("bad_request");
  return v;
}

function id(v: unknown, max = 64): string {
  if (!isB64Url(v, max)) throw new CodeError("bad_request");
  return v;
}

function mp(v: unknown): Uint8Array | null {
  if (v === null) return null;
  if (!isStr(v, MAX.mp, 1)) throw new CodeError("bad_request");
  return enc.encode(v);
}

function json(s: string): unknown {
  try {
    return JSON.parse(s) as unknown;
  } catch {
    throw new CodeError("bad_wasm_output");
  }
}

function asPasskeySession(s: unknown): PasskeySession {
  const x = s as Partial<PasskeySession> | null;
  if (!x || typeof x.passkeyCreatePrepare !== "function" || typeof x.passkeyGet !== "function") throw new CodeError("locked");
  return x as PasskeySession;
}

/** Handlers over the current session (`null` = locked). `recorder` records a sign-in's use (AP-D3). */
export function passkeyHandlers(session: () => unknown, recorder: UseRecorder = new UseRecorder()): Readonly<Record<string, RpcHandler>> {
  const need = (): PasskeySession => asPasskeySession(session());
  return {
    passkeyCreatePreflight: async (p) => {
      const o = params(p, ["optionsJson", "frameUrl", "topUrl", "ancestors"]);
      return json(need().passkeyCreatePreflight(options(o["optionsJson"]), url(o["frameUrl"]), urlOrNull(o["topUrl"]), ancestors(o["ancestors"])));
    },

    // Review P4C-4: prepare (nothing written), then the worker re-checks its request and commits.
    passkeyCreatePrepare: async (p) => {
      const o = params(p, ["optionsJson", "frameUrl", "topUrl", "ancestors", "mp", "vaultId", "requestId"]);
      const s = need();
      const secret = mp(o["mp"]);
      const vaultId = o["vaultId"] === null ? null : id(o["vaultId"]);
      s.passkeyCreatePrepare(options(o["optionsJson"]), url(o["frameUrl"]), urlOrNull(o["topUrl"]), ancestors(o["ancestors"]), secret, vaultId, requestId(o["requestId"]));
      return null;
    },

    passkeyCreateCommit: async (p) => {
      const o = params(p, ["requestId"]);
      const s = need();
      await s.ensureFresh();
      const r = await s.passkeyCreateCommit(requestId(o["requestId"]));
      return { result: json(r), deviceState: bytesToB64(s.deviceState()) };
    },

    passkeyCreateDiscard: async (p) => {
      const o = params(p, ["requestId"]);
      need().passkeyCreateDiscard(requestId(o["requestId"]));
      return null;
    },

    passkeyGetCandidates: async (p) => {
      const o = params(p, ["optionsJson", "frameUrl", "topUrl", "ancestors"]);
      return json(need().passkeyGetCandidates(options(o["optionsJson"]), url(o["frameUrl"]), urlOrNull(o["topUrl"]), ancestors(o["ancestors"])));
    },

    passkeyGet: async (p) => {
      const o = params(p, ["optionsJson", "vaultId", "itemId", "credentialId", "frameUrl", "topUrl", "ancestors", "mp"]);
      const s = need();
      const credentialJson = s.passkeyGet(
        options(o["optionsJson"]),
        id(o["vaultId"]),
        id(o["itemId"]),
        id(o["credentialId"], 1400),
        url(o["frameUrl"]),
        urlOrNull(o["topUrl"]),
        ancestors(o["ancestors"]),
        mp(o["mp"]),
      );
      recorder.record(s);
      return { credentialJson };
    },
  };
}

/** Timers (injected in the unit tests). */
export interface RecorderDeps {
  readonly later: (f: () => void) => void;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
}

const DEFAULT_DEPS: RecorderDeps = {
  later: (f) => void setTimeout(f, 0),
  setTimer: (fn, ms) => setTimeout(fn, ms),
  clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
};

/**
 * AP-D3 (data-model §21.2): after a sign-in, `last_used_at` is written best effort. Started on a later
 * task, so the credential's answer goes out first and isn't delayed; never awaited by the sign-in, and
 * any failure (thrown or rejected, a binding without the method) is dropped: it never fails the
 * sign-in.
 *
 * The write is a network commit that holds the one-call WASM session (`busy` for any other call) until
 * it ends, so it is tracked: the other handlers wait for it first ([`withRecordWait`], final review L1).
 */
export class UseRecorder {
  private inflight: Promise<unknown> | null = null;

  constructor(private readonly d: RecorderDeps = DEFAULT_DEPS) {}

  /** Records the last `passkeyGet`'s use on a later task. */
  record(s: Partial<Pick<PasskeySession, "passkeyRecordUse">>): void {
    this.d.later(() => {
      try {
        if (typeof s.passkeyRecordUse !== "function") return;
        const tracked: Promise<unknown> = s
          .passkeyRecordUse()
          .catch(() => undefined)
          .finally(() => {
            if (this.inflight === tracked) this.inflight = null;
          });
        this.inflight = tracked;
      } catch {
        // best effort
      }
    });
  }

  /** Whether a record is in flight now. */
  get busy(): boolean {
    return this.inflight !== null;
  }

  /** Resolves true once no record is in flight, or false after `maxMs` with one still running. */
  async settled(maxMs: number): Promise<boolean> {
    if (!this.inflight) return true;
    let timer: unknown = null;
    const late = new Promise<false>((r) => {
      timer = this.d.setTimer(() => r(false), maxMs);
    });
    try {
      while (this.inflight) {
        const done = await Promise.race([this.inflight.then(() => true as const), late]);
        if (!done) return false;
      }
      return true;
    } finally {
      this.d.clearTimer(timer);
    }
  }
}

/** The one-shot form of [`UseRecorder.record`] (untracked). */
export function recordUse(s: Partial<Pick<PasskeySession, "passkeyRecordUse">>, later: (f: () => void) => void = DEFAULT_DEPS.later): void {
  new UseRecorder({ ...DEFAULT_DEPS, later }).record(s);
}

/**
 * Sign-in and fill calls: they wait for a passkey use being recorded up to [`RECORD_WAIT_LONG_MS`]
 * instead of failing `busy` (final review L1): a record ends within the transport's 30 s cap per request.
 */
export const SIGN_IN_AND_FILL: readonly string[] = [
  "passkeyGetCandidates",
  "passkeyGet",
  "match",
  "fillValues",
  "manualFillValues",
  "totp",
  "identityValues",
  "identityIdValue",
  "cardValues",
  "recipeValues",
];
/** How long a sign-in or fill call waits for a record in flight. */
export const RECORD_WAIT_LONG_MS = 45_000;
/** How long any other call waits for it (as for an HIBP step, hibp-pacer.ts `HIBP_WAIT_MS`). */
export const RECORD_WAIT_MS = 5_000;

/**
 * Wraps the offscreen handlers (offscreen/index.ts): each one but `exempt` first waits for a passkey
 * use being recorded (it holds the WASM session): a sign-in or fill call ([`SIGN_IN_AND_FILL`]) up to
 * `longMs`, any other up to `shortMs`, then fails with `busy` instead of hanging.
 */
export function withRecordWait(
  handlers: Record<string, Handler>,
  recorder: Pick<UseRecorder, "settled">,
  exempt: readonly string[],
  shortMs = RECORD_WAIT_MS,
  longMs = RECORD_WAIT_LONG_MS,
): void {
  for (const [name, h] of Object.entries(handlers)) {
    if (exempt.includes(name)) continue;
    const maxMs = SIGN_IN_AND_FILL.includes(name) ? longMs : shortMs;
    handlers[name] = async (p) => {
      if (!(await recorder.settled(maxMs))) throw new CodeError("busy");
      return h(p);
    };
  }
}
