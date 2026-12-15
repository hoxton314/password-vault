// The offscreen document's rotation RPC handlers (Phase 6, standalone mode; docs/PHASE6-IPC.md §5):
// glue between the worker's `rotation*` vault calls and the WASM `VaultSession.rotation*` methods.
// Every parameter is checked here; every answer goes through the same parser as the daemon's
// (src/shared/rotation-types.ts), so both modes give the worker identical shapes. Only
// `rotationFillValues` returns a secret. A typed password arrives as SecretBytes and is zeroed here
// (the binding wipes its own copy).

import { bytesToB64 } from "../shared/b64.js";
import { MAX, isSecretBytes } from "../shared/messages.js";
import { CodeError, type RpcHandler } from "../shared/port-rpc.js";
import {
  FOUND_BY,
  OUTCOMES,
  parseCandidateView,
  parseLearnUrl,
  parseRotationCurrent,
  parseRotationFillValues,
  parseRotationQueue,
  parseStartResult,
} from "../shared/rotation-types.js";
import { hasExactly, isB64Url, isInt, isObj, isStr, type Obj } from "../shared/validate.js";
import type { VaultSession } from "./wasm-api.js";

function params(v: unknown, keys: readonly string[]): Obj {
  if (!isObj(v) || !hasExactly(v, keys)) throw new CodeError("bad_request");
  return v;
}

function str(v: unknown, max: number, min = 0): string {
  if (!isStr(v, max, min)) throw new CodeError("bad_request");
  return v;
}

function strOrNull(v: unknown, max: number): string | null {
  return v === null ? null : str(v, max);
}

function id(v: unknown): string {
  if (!isB64Url(v, 64)) throw new CodeError("bad_request");
  return v;
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[]): T {
  if (!allowed.includes(v as T)) throw new CodeError("bad_request");
  return v as T;
}

function parsed<T>(v: T | null | undefined): T {
  if (v === null || v === undefined) throw new CodeError("bad_wasm_output");
  return v;
}

/** The page hints of `rotation_generate` (§3): untrusted page attributes; `pattern` is never sent. */
export function pageHints(v: unknown): { passwordrules: string | null; min_length: number | null; max_length: number | null } | null {
  if (v === null) return null;
  const o = params(v, ["passwordrules", "min_length", "max_length"]);
  const len = (x: unknown): number | null => {
    if (x === null) return null;
    if (!isInt(x, 0, 10_000)) throw new CodeError("bad_request");
    return x;
  };
  return { passwordrules: strOrNull(o["passwordrules"], 2048), min_length: len(o["min_length"]), max_length: len(o["max_length"]) };
}

export function rotationHandlers(session: () => VaultSession | null): Record<string, RpcHandler> {
  const need = (): VaultSession => {
    const s = session();
    if (!s) throw new CodeError("locked");
    return s;
  };
  /** A write: refresh the token first, then the call; the new device state goes back for storage. */
  const write = async <T>(fn: (s: VaultSession) => Promise<T>): Promise<{ result: T; deviceState: string }> => {
    const s = need();
    await s.ensureFresh();
    const result = await fn(s);
    return { result, deviceState: bytesToB64(s.deviceState()) };
  };
  return {
    rotationQueue: async (p) => {
      const o = params(p, ["dayStartMs"]);
      if (!isInt(o["dayStartMs"])) throw new CodeError("bad_request");
      return parsed(parseRotationQueue(need().rotationQueue(o["dayStartMs"], null)));
    },
    rotationCurrent: async (p) => {
      const o = params(p, ["url", "topUrl"]);
      const r = parseRotationCurrent(need().rotationCurrent(str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192)));
      if (r === undefined) throw new CodeError("bad_wasm_output");
      return r;
    },
    rotationStart: async (p) => {
      const o = params(p, ["vaultId", "itemId"]);
      return write(async (s) => parsed(parseStartResult(await s.rotationStart(id(o["vaultId"]), id(o["itemId"])))));
    },
    rotationRecordDiscovery: async (p) => {
      const o = params(p, ["vaultId", "itemId", "foundBy", "locatingMs"]);
      const ms = o["locatingMs"];
      if (ms !== null && !isInt(ms)) throw new CodeError("bad_request");
      const foundBy = oneOf(o["foundBy"], FOUND_BY);
      return write((s) => s.rotationRecordDiscovery(id(o["vaultId"]), id(o["itemId"]), foundBy, ms));
    },
    rotationSetSubStep: async (p) => {
      const o = params(p, ["vaultId", "itemId", "subStep"]);
      const sub = oneOf(o["subStep"], ["signing_in", "verifying"] as const);
      return write((s) => s.rotationSetSubStep(id(o["vaultId"]), id(o["itemId"]), sub));
    },
    rotationGenerate: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "pageHints"]);
      const hints = pageHints(o["pageHints"]);
      return write(async (s) =>
        parsed(parseCandidateView(await s.rotationGenerate(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192), hints))),
      );
    },
    rotationSetGeneratorPolicy: async (p) => {
      const o = params(p, ["vaultId", "itemId", "policy"]);
      if (o["policy"] !== null && !isObj(o["policy"])) throw new CodeError("bad_request");
      return write(async (s) => {
        // Lead decision (b): in the WASM rebuild (rot-wasm2); an older module answers this code.
        if (typeof s.rotationSetGeneratorPolicy !== "function") throw new CodeError("not_available");
        await s.rotationSetGeneratorPolicy(id(o["vaultId"]), id(o["itemId"]), o["policy"]);
      });
    },
    rotationFillValues: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      return parsed(parseRotationFillValues(need().rotationFillValues(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1), strOrNull(o["topUrl"], 8192))));
    },
    rotationSubmitted: async (p) => {
      const o = params(p, ["vaultId", "itemId"]);
      return write((s) => s.rotationSubmitted(id(o["vaultId"]), id(o["itemId"])));
    },
    rotationOutcome: async (p) => {
      const o = params(p, ["vaultId", "itemId", "outcome", "snooze", "reason", "works"]);
      const outcome = oneOf(o["outcome"], OUTCOMES);
      const opt = (v: unknown): string | null => strOrNull(v, 16);
      return write((s) => s.rotationOutcome(id(o["vaultId"]), id(o["itemId"]), outcome, opt(o["snooze"]), opt(o["reason"]), opt(o["works"])));
    },
    rotationLearnUrl: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url"]);
      return write(async (s) => parsed(parseLearnUrl(await s.rotationLearnUrl(id(o["vaultId"]), id(o["itemId"]), str(o["url"], 8192, 1)))));
    },
    rotationSaveTyped: async (p) => {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "password"]);
      const raw = o["password"];
      if (!isSecretBytes(raw, MAX.password * 4)) throw new CodeError("bad_request");
      const pw = Uint8Array.from(raw);
      raw.fill(0);
      try {
        const vaultId = id(o["vaultId"]);
        const itemId = id(o["itemId"]);
        const url = str(o["url"], 8192, 1);
        const topUrl = strOrNull(o["topUrl"], 8192);
        return await write(async (s) => parsed(parseCandidateView(await s.rotationSaveTyped(vaultId, itemId, url, topUrl, pw))));
      } finally {
        // The binding zeroes it before it returns; again here for the paths that never reached it.
        pw.fill(0);
      }
    },
  };
}
