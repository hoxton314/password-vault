// The offscreen document's passkey RPC handlers (PLAN §4 "Passkeys (D5b)", TM-R26): glue between the
// service worker and `VaultSession`'s passkey methods (crates/pvault-wasm/src/client/js/passkey.rs).
// The checks (RP ID against the frame, https, UV, D24) and the authenticator are the core's; this
// file only checks parameter shapes and passes the browser-reported URLs through.

import { bytesToB64 } from "../shared/b64.js";
import { MAX } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import { hasExactly, isB64Url, isHttpUrl, isObj, isStr, type Obj } from "../shared/validate.js";
import { MAX_ANCESTORS, MAX_OPTIONS_JSON } from "../passkey/protocol.js";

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

/** Handlers over the current session (`null` = locked). */
export function passkeyHandlers(session: () => unknown): Readonly<Record<string, RpcHandler>> {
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
      recordUse(s);
      return { credentialJson };
    },
  };
}

/**
 * AP-D3 (data-model §21.2): after a sign-in, `last_used_at` is written best effort. Started on a later
 * task, so the credential's answer goes out first and isn't delayed; never awaited, and any failure
 * (thrown or rejected, a binding without the method) is dropped: it never fails the sign-in.
 */
export function recordUse(s: Partial<Pick<PasskeySession, "passkeyRecordUse">>, later: (f: () => void) => void = (f) => void setTimeout(f, 0)): void {
  later(() => {
    try {
      if (typeof s.passkeyRecordUse !== "function") return;
      void s.passkeyRecordUse().catch(() => undefined);
    } catch {
      // best effort
    }
  });
}
