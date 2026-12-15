// Paired mode (D65) of the rotation vault calls (Phase 6, docs/PHASE6-IPC.md §3): the worker's
// `rotation*` methods (the names and parameters the offscreen rotation-host.ts serves) mapped onto the
// native-messaging v2 `rotation_*` kinds, read with the same parsers, and answered in the same shapes
// (writes: `{result, deviceState: null}`). The daemon matches and decides; D24 prompts happen in the
// desktop app (`reauth_required` there → `desktop_not_confirmed`, paired-mode.ts).

import { MAX, isSecretBytes } from "../shared/messages.js";
import { CodeError } from "../shared/port-rpc.js";
import {
  FOUND_BY,
  OUTCOMES,
  parseCandidateView,
  parseLearnUrl,
  parsePendingOpen,
  parseRotationCurrent,
  parseRotationFillValues,
  parseRotationQueue,
  parseStartResult,
} from "../shared/rotation-types.js";
import { hasExactly, isB64Url, isInt, isObj, isStr, type Obj } from "../shared/validate.js";
import type { PairedVaultDeps } from "./paired-vault.js";

/** Waits for a desktop prompt (D24 MP): as paired-vault.ts. */
const PROMPT_MS = 150_000;
/** A generate or typed save waits for the HIBP check and the server's acknowledgement. */
const SAVE_MS = 60_000;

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

function ids(o: Obj): { vault_id: string; item_id: string } {
  return { vault_id: id(o["vaultId"]), item_id: id(o["itemId"]) };
}

function oneOf<T extends string>(v: unknown, allowed: readonly T[]): T {
  if (!allowed.includes(v as T)) throw new CodeError("bad_request");
  return v as T;
}

function out<T>(v: T | null | undefined): T {
  if (v === null || v === undefined) throw new CodeError("bad_daemon_output");
  return v;
}

const written = <T>(result: T): { result: T; deviceState: null } => ({ result, deviceState: null });

/** Rotation methods in paired mode (`not_available_paired` for an unknown one). */
export async function pairedRotation(d: PairedVaultDeps, method: string, p: unknown, timeoutMs?: number): Promise<unknown> {
  switch (method) {
    case "rotationQueue": {
      const o = params(p, ["dayStartMs"]);
      if (!isInt(o["dayStartMs"])) throw new CodeError("bad_request");
      return out(parseRotationQueue(await d.request("rotation_queue", { day_start_ms: o["dayStartMs"] }, timeoutMs)));
    }
    case "rotationCurrent": {
      const o = params(p, ["url", "topUrl"]);
      const r = parseRotationCurrent(await d.request("rotation_current", { url: str(o["url"], 8192, 1), top_url: strOrNull(o["topUrl"], 8192) }, timeoutMs));
      if (r === undefined) throw new CodeError("bad_daemon_output");
      return r;
    }
    case "rotationPendingOpen": {
      params(p, []);
      const r = parsePendingOpen(await d.request("rotation_pending_open", {}, timeoutMs));
      if (r === undefined) throw new CodeError("bad_daemon_output");
      return r;
    }
    case "rotationStart": {
      const o = params(p, ["vaultId", "itemId"]);
      return written(out(parseStartResult(await d.request("rotation_start", ids(o), timeoutMs))));
    }
    case "rotationRecordDiscovery": {
      const o = params(p, ["vaultId", "itemId", "foundBy", "locatingMs"]);
      const ms = o["locatingMs"];
      if (ms !== null && !isInt(ms)) throw new CodeError("bad_request");
      await d.request("rotation_record_discovery", { ...ids(o), found_by: oneOf(o["foundBy"], FOUND_BY), locating_ms: ms }, timeoutMs);
      return written(undefined);
    }
    case "rotationSetSubStep": {
      const o = params(p, ["vaultId", "itemId", "subStep"]);
      await d.request("rotation_set_sub_step", { ...ids(o), sub_step: oneOf(o["subStep"], ["signing_in", "verifying"] as const) }, timeoutMs);
      return written(undefined);
    }
    case "rotationGenerate": {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "pageHints"]);
      const h = o["pageHints"];
      if (h !== null && !isObj(h)) throw new CodeError("bad_request");
      const r = await d.request("rotation_generate", { ...ids(o), url: str(o["url"], 8192, 1), top_url: strOrNull(o["topUrl"], 8192), page_hints: h }, SAVE_MS);
      return written(out(parseCandidateView(r)));
    }
    case "rotationSetGeneratorPolicy": {
      const o = params(p, ["vaultId", "itemId", "policy"]);
      if (o["policy"] !== null && !isObj(o["policy"])) throw new CodeError("bad_request");
      await d.request("rotation_set_generator_policy", { ...ids(o), policy: o["policy"] }, timeoutMs);
      return written(undefined);
    }
    case "rotationFillValues": {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl"]);
      const r = await d.request("rotation_fill_values", { ...ids(o), url: str(o["url"], 8192, 1), top_url: strOrNull(o["topUrl"], 8192) }, PROMPT_MS);
      return out(parseRotationFillValues(r));
    }
    case "rotationSubmitted": {
      const o = params(p, ["vaultId", "itemId"]);
      await d.request("rotation_submitted", ids(o), timeoutMs);
      return written(undefined);
    }
    case "rotationOutcome": {
      const o = params(p, ["vaultId", "itemId", "outcome", "snooze", "reason", "works"]);
      const fields: Record<string, unknown> = { ...ids(o), outcome: oneOf(o["outcome"], OUTCOMES) };
      for (const k of ["snooze", "reason", "works"] as const) if (o[k] !== null) fields[k] = str(o[k], 16, 1);
      await d.request("rotation_outcome", fields, PROMPT_MS);
      return written(undefined);
    }
    case "rotationLearnUrl": {
      const o = params(p, ["vaultId", "itemId", "url"]);
      return written(out(parseLearnUrl(await d.request("rotation_learn_url", { ...ids(o), url: str(o["url"], 8192, 1) }, timeoutMs))));
    }
    case "rotationSaveTyped": {
      const o = params(p, ["vaultId", "itemId", "url", "topUrl", "password"]);
      const raw = o["password"];
      if (!isSecretBytes(raw, MAX.password * 4)) throw new CodeError("bad_request");
      // Native messaging is JSON: the password goes as a string (as `update_password` does); the bytes
      // are zeroed at once. The string can't be wiped (residual, like every paired value).
      const bytes = Uint8Array.from(raw);
      let password: string;
      try {
        password = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
      } catch {
        throw new CodeError("bad_request");
      } finally {
        bytes.fill(0);
        raw.fill(0);
      }
      const r = await d.request("rotation_save_typed", { ...ids(o), url: str(o["url"], 8192, 1), top_url: strOrNull(o["topUrl"], 8192), password }, PROMPT_MS);
      return written(out(parseCandidateView(r)));
    }
    default:
      throw new CodeError("not_available_paired");
  }
}

/** Whether `method` is a rotation vault method. */
export function isRotationMethod(method: string): boolean {
  return method.startsWith("rotation");
}
