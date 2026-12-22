// Native-messaging protocol version 2 (D65, BRIEF-D65 "The native-messaging protocol, version 2"):
// pairing with the desktop app and the mutually authenticated session, end to end between the
// extension and the daemon (pvault-nm-host only relays). Pure: byte strings, the pairing code and the
// validators for what the host sends. WebCrypto is used only for SHA-256 here; signing and verifying
// are in src/background/ext-key.ts and native-session.ts.
//
// Signed messages are `label ‖ 0x00 ‖ fields`, fixed-length fields concatenated in order. Binary
// fields travel as base64url without padding. Public keys are 65-byte uncompressed SEC1 P-256 points;
// signatures are ECDSA P-256 / SHA-256 in IEEE P1363 form (r ‖ s, 64 bytes; WebCrypto's own form).

import { b64UrlToBytes, bytesToB64Url } from "./b64.js";
import { MAX_RETRY_AFTER_S, isErrorCode } from "./messages.js";
import { type ThemeId, parseTheme } from "./theme.js";
import { type Obj, isInt, isObj, isStr } from "./validate.js";

export const NM_PROTOCOL_V2 = 2;

export const LABEL_PAIR = "pvault/v1/nm-pair";
/** Pairing v2.1 (BRIEF-D65 "Pairing v2.1", D65A-1/D65B-1): the commitment to the extension's nonce. */
export const LABEL_PAIR_COMMIT = "pvault/v1/nm-pair-commit";
/** Pairing v2.1: what the daemon signs in `paired`. */
export const LABEL_PAIRED = "pvault/v1/nm-paired";
export const LABEL_AUTH_DAEMON = "pvault/v1/nm-auth/daemon";
export const LABEL_AUTH_EXT = "pvault/v1/nm-auth/ext";

export const LEN = {
  publicKey: 65,
  pairingId: 16,
  nonce: 32,
  signature: 64,
} as const;

/** `label` ≤ 64 characters (stored pairings; a `pair_begin` label is one of `PAIR_LABEL_*` below). */
export const MAX_LABEL = 64;

/**
 * Review D65D-1: `pair_begin`'s label is exactly "<browser> on <system>" from these lists (the daemon's
 * `pvault_native::ipc::text::pair_label` has the same ones and refuses anything else with
 * `bad_request`). The owner's pairing prompt then shows nothing a host typed freely: no fake code 2,
 * no instruction.
 */
// "goon": a browser that pairs with the daemon itself, without this extension (D98); the
// extension never sends it, but the list stays the daemon's (`ipc::text::PAIR_LABEL_BROWSERS`).
export const PAIR_LABEL_BROWSERS = ["Edge", "Chrome", "Chromium", "Brave", "goon"] as const;
export const PAIR_LABEL_SYSTEMS = ["Linux", "Windows", "macOS", "ChromeOS"] as const;

/** Whether `v` is one of the 16 pairing labels. */
export function isPairLabel(v: unknown): v is string {
  if (typeof v !== "string") return false;
  const i = v.indexOf(" on ");
  if (i < 0) return false;
  const browser = v.slice(0, i);
  const system = v.slice(i + 4);
  return (PAIR_LABEL_BROWSERS as readonly string[]).includes(browser) && (PAIR_LABEL_SYSTEMS as readonly string[]).includes(system);
}

function systemOf(ua: string): (typeof PAIR_LABEL_SYSTEMS)[number] {
  return /Windows/.test(ua) ? "Windows" : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "ChromeOS" : "Linux";
}

/**
 * Whether the desktop app on this system serves the `passkey_*` requests (D66: Linux only; on Windows
 * it answers `unsupported`, D103). Says nothing about the vault, so a page may notice it.
 */
export function desktopServesPasskeys(ua: string): boolean {
  return systemOf(ua) !== "Windows";
}

/**
 * This browser's pairing label from its user agent (and, where the browser has them, its
 * `navigator.userAgentData` brands and Brave's `navigator.brave`). An unknown system says "Linux":
 * the desktop app that pairs runs there (or on Windows, D103).
 */
export function pairingLabelFor(ua: string, brands: readonly string[] | null, brave: boolean): string {
  let browser: (typeof PAIR_LABEL_BROWSERS)[number];
  if (brave || brands?.includes("Brave")) browser = "Brave";
  else if (brands?.includes("Microsoft Edge") || /\bEdg\//.test(ua)) browser = "Edge";
  else if (brands === null || brands.includes("Google Chrome")) browser = "Chrome";
  else browser = "Chromium";
  return `${browser} on ${systemOf(ua)}`;
}

/** How long the extension waits for the owner's decision on a pairing (the daemon's own is 2 min). */
export const PAIR_DECISION_MS = 180_000;

/**
 * `cooldown`: the daemon's pairing attempt limit (crates/pvault-daemon nm/limit.rs) refused
 * `pair_begin` at once, before any `pair_pending`; `details.retry_after_s` says for how long.
 */
export const PAIR_REFUSAL_REASONS = ["denied", "wrong_code", "no_touch", "timeout", "locked", "bad_reveal", "cooldown"] as const;
export type PairRefusal = (typeof PAIR_REFUSAL_REASONS)[number];

const enc = new TextEncoder();

/** `label ‖ 0x00 ‖ parts…`, each part checked against its fixed length. */
export function labelled(label: string, parts: ReadonlyArray<readonly [Uint8Array, number]>): Uint8Array {
  const l = enc.encode(label);
  let n = l.length + 1;
  for (const [p, len] of parts) {
    if (p.length !== len) throw new Error("bad_field_length");
    n += len;
  }
  const out = new Uint8Array(n);
  out.set(l, 0);
  out[l.length] = 0;
  let o = l.length + 1;
  for (const [p] of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

/**
 * The input to SHA-256 for the pairing code (v2.1): it covers the extension's nonce, which the host
 * only learns from `pair_reveal`, after it committed to `pairing_id` and `daemon_nonce`. So a relay
 * can't grind its values towards a code of its choice (D65B-1).
 */
export function pairCodeInput(extKey: Uint8Array, daemonKey: Uint8Array, pairingId: Uint8Array, daemonNonce: Uint8Array, extNonce: Uint8Array): Uint8Array {
  return labelled(LABEL_PAIR, [
    [extKey, LEN.publicKey],
    [daemonKey, LEN.publicKey],
    [pairingId, LEN.pairingId],
    [daemonNonce, LEN.nonce],
    [extNonce, LEN.nonce],
  ]);
}

/** `commit` in `pair_begin`: SHA-256(LABEL_PAIR_COMMIT ‖ 0x00 ‖ ext_nonce). */
export async function pairCommit(extNonce: Uint8Array): Promise<Uint8Array> {
  return sha256(labelled(LABEL_PAIR_COMMIT, [[extNonce, LEN.nonce]]));
}

/** What the daemon signs in `paired` (`daemon_sig`), verified with the `welcome` key before pinning it. */
export function pairedMessage(extKey: Uint8Array, daemonKey: Uint8Array, pairingId: Uint8Array, daemonNonce: Uint8Array, extNonce: Uint8Array): Uint8Array {
  return labelled(LABEL_PAIRED, [
    [extKey, LEN.publicKey],
    [daemonKey, LEN.publicKey],
    [pairingId, LEN.pairingId],
    [daemonNonce, LEN.nonce],
    [extNonce, LEN.nonce],
  ]);
}

async function sha256(b: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", new Uint8Array(b)));
}

/** What the daemon signs in `auth_challenge` (`daemon_sig`). */
export function authDaemonMessage(pairingId: Uint8Array, extNonce: Uint8Array, daemonNonce: Uint8Array): Uint8Array {
  return labelled(LABEL_AUTH_DAEMON, [
    [pairingId, LEN.pairingId],
    [extNonce, LEN.nonce],
    [daemonNonce, LEN.nonce],
  ]);
}

/** What the extension signs in `auth_finish` (`ext_sig`). */
export function authExtMessage(pairingId: Uint8Array, extNonce: Uint8Array, daemonNonce: Uint8Array): Uint8Array {
  return labelled(LABEL_AUTH_EXT, [
    [pairingId, LEN.pairingId],
    [extNonce, LEN.nonce],
    [daemonNonce, LEN.nonce],
  ]);
}

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/** Crockford base32 (upper case, no padding, most significant bit first). */
export function crockford32(bytes: Uint8Array): string {
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = (acc << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD[(acc >> (bits - 5)) & 31]!;
      bits -= 5;
    }
    acc &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD[(acc << (5 - bits)) & 31]!;
  return out;
}

/** The 6-character pairing code shown in the extension and typed into the daemon's prompt. */
export async function pairingCode(extKey: Uint8Array, daemonKey: Uint8Array, pairingId: Uint8Array, daemonNonce: Uint8Array, extNonce: Uint8Array): Promise<string> {
  return crockford32(await sha256(pairCodeInput(extKey, daemonKey, pairingId, daemonNonce, extNonce))).slice(0, 6);
}

// Pairing v2.2 (BRIEF-D65 "Pairing v2.2", review D65C-3): after the owner's code and touch the daemon
// answers a provisional `paired` and its prompt shows code 2, which the owner types here. Only a match
// (`pair_confirm` → `ok`) pins anything: a host that never raised the daemon's prompt can't show it.

/** Code 2's hash label (daemon → owner → extension). */
export const LABEL_PAIR_D2E = "pvault/v1/nm-pair-d2e";

/** The input to SHA-256 for code 2: the same fixed-length fields as the pairing code, its own label. */
export function pairCode2Input(extKey: Uint8Array, daemonKey: Uint8Array, pairingId: Uint8Array, daemonNonce: Uint8Array, extNonce: Uint8Array): Uint8Array {
  return labelled(LABEL_PAIR_D2E, [
    [extKey, LEN.publicKey],
    [daemonKey, LEN.publicKey],
    [pairingId, LEN.pairingId],
    [daemonNonce, LEN.nonce],
    [extNonce, LEN.nonce],
  ]);
}

/** Code 2: the first 6 Crockford base32 characters of SHA-256(pairCode2Input). */
export async function pairingCode2(extKey: Uint8Array, daemonKey: Uint8Array, pairingId: Uint8Array, daemonNonce: Uint8Array, extNonce: Uint8Array): Promise<string> {
  return crockford32(await sha256(pairCode2Input(extKey, daemonKey, pairingId, daemonNonce, extNonce))).slice(0, 6);
}

/**
 * A typed code in canonical form, exactly as the daemon reads one (crates/pvault-daemon nm
 * `normalise_code`, review D65D-3): ASCII only. Spaces and hyphens are dropped, letters upper-cased,
 * `O` → `0`, `I`/`L` → `1`; any other character gives null (no match). Both sides test against the
 * fixture's `code_normalise` cases.
 */
export function normaliseCode(typed: string): string | null {
  let out = "";
  for (const ch of typed) {
    if (ch === " " || ch === "-") continue;
    if (!/^[A-Za-z0-9]$/.test(ch)) return null;
    const c = ch.toUpperCase();
    out += c === "O" ? "0" : c === "I" || c === "L" ? "1" : c;
  }
  return out;
}

/** Whether two codes are equal, without an early exit. */
export function codeEq(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}

/** Decodes a fixed-length base64url field, or null. */
export function fixedBytes(v: unknown, len: number): Uint8Array | null {
  if (!isStr(v, 256, 1) || !/^[A-Za-z0-9_-]+$/.test(v)) return null;
  try {
    const b = b64UrlToBytes(v);
    // Canonical encoding only (no padding, no trailing bits).
    return b.length === len && bytesToB64Url(b) === v ? b : null;
  } catch {
    return null;
  }
}

/** An uncompressed SEC1 P-256 point (0x04 ‖ X ‖ Y), or null. */
export function publicKeyBytes(v: unknown): Uint8Array | null {
  const b = fixedBytes(v, LEN.publicKey);
  return b !== null && b[0] === 0x04 ? b : null;
}

export function b64u(b: Uint8Array): string {
  return bytesToB64Url(b);
}

// ---------------------------------------------------------------------------------------------------
// What the host sends (TM-R27: never trusted until a parser accepts it)

export type HostMessage =
  | {
      readonly kind: "welcome";
      readonly id: number | null;
      readonly protocol: number;
      readonly state: string;
      readonly daemonKey: Uint8Array | null;
      readonly hostVersion: string | null;
      /**
       * A protocol-2 host answered but no daemon is behind it (`daemon_key: null`, `state:
       * "daemon_unavailable"`; crates/pvault-nm-host): the desktop app isn't running. The host keeps the
       * port open; the extension drops it and tries again later.
       */
      readonly daemonUnavailable: boolean;
    }
  | { readonly kind: "pair_pending"; readonly id: number; readonly pairingId: Uint8Array; readonly daemonNonce: Uint8Array }
  /** `daemonSig` null: missing or malformed (v2.1 refuses such a `paired`). */
  | { readonly kind: "paired"; readonly id: number; readonly pairingId: Uint8Array; readonly daemonSig: Uint8Array | null }
  | { readonly kind: "auth_challenge"; readonly id: number; readonly daemonNonce: Uint8Array; readonly daemonSig: Uint8Array }
  | { readonly kind: "authenticated"; readonly id: number; readonly state: string }
  /** `retryAfterS`: `details.retry_after_s` (seconds; sent with `pair_refused` / `cooldown`), else null. */
  | { readonly kind: "error"; readonly id: number | null; readonly code: string; readonly reason: string | null; readonly retryAfterS: number | null }
  /** Any other answer to request `id` (paired requests, `status`, `ok`). */
  | { readonly kind: "response"; readonly id: number; readonly payload: unknown }
  | {
      readonly kind: "event";
      readonly event: "locked" | "unlocked" | "pairing_removed" | "daemon_unavailable" | "state" | "rotation_open" | "pastes_changed";
      readonly state: string | null;
    }
  | { readonly kind: "other" };

const OTHER: HostMessage = { kind: "other" };

function msgId(m: Obj): number | null {
  return isInt(m["id"], 0, 2 ** 31) ? m["id"] : null;
}

/**
 * The payload of a plain answer: `result` if the message has one, else the message without `type`
 * and `id` (so `{type:"status",id,state}` gives `{state}` and `{type:"ok",id}` gives `{}`).
 */
function payloadOf(m: Obj): unknown {
  if (Object.hasOwn(m, "result")) return m["result"];
  const out: Obj = {};
  for (const [k, v] of Object.entries(m)) if (k !== "type" && k !== "id") out[k] = v;
  return out;
}

export function parseHostMessage(m: unknown): HostMessage {
  if (!isObj(m) || !isStr(m["type"], 32, 1)) return OTHER;
  const id = msgId(m);
  switch (m["type"]) {
    case "welcome": {
      if (!isInt(m["protocol"], 0, 1000) || !isStr(m["state"], 64)) return OTHER;
      const raw = m["daemon_key"];
      const daemonKey = raw === undefined || raw === null ? null : publicKeyBytes(raw);
      if (raw !== undefined && raw !== null && daemonKey === null) return OTHER;
      // No daemon behind the host: `daemon_key: null` and/or `state: "daemon_unavailable"`.
      const daemonUnavailable = m["protocol"] >= NM_PROTOCOL_V2 && (daemonKey === null || m["state"] === "daemon_unavailable");
      return {
        kind: "welcome",
        id,
        protocol: m["protocol"],
        state: m["state"],
        daemonKey,
        hostVersion: isStr(m["host_version"], 64) ? m["host_version"] : null,
        daemonUnavailable,
      };
    }
    case "pair_pending": {
      const pairingId = fixedBytes(m["pairing_id"], LEN.pairingId);
      const daemonNonce = fixedBytes(m["daemon_nonce"], LEN.nonce);
      return id !== null && pairingId && daemonNonce ? { kind: "pair_pending", id, pairingId, daemonNonce } : OTHER;
    }
    case "paired": {
      const pairingId = fixedBytes(m["pairing_id"], LEN.pairingId);
      const daemonSig = fixedBytes(m["daemon_sig"], LEN.signature);
      return id !== null && pairingId ? { kind: "paired", id, pairingId, daemonSig } : OTHER;
    }
    case "auth_challenge": {
      const daemonNonce = fixedBytes(m["daemon_nonce"], LEN.nonce);
      const daemonSig = fixedBytes(m["daemon_sig"], LEN.signature);
      return id !== null && daemonNonce && daemonSig ? { kind: "auth_challenge", id, daemonNonce, daemonSig } : OTHER;
    }
    case "authenticated":
      return id !== null && isStr(m["state"], 64) ? { kind: "authenticated", id, state: m["state"] } : OTHER;
    case "error": {
      if (!isErrorCode(m["code"])) return OTHER;
      const d = m["details"];
      const reason = isObj(d) && isErrorCode(d["reason"]) ? d["reason"] : null;
      const retryAfterS = isObj(d) && isInt(d["retry_after_s"], 0, MAX_RETRY_AFTER_S) ? d["retry_after_s"] : null;
      return { kind: "error", id, code: m["code"], reason, retryAfterS };
    }
    case "event":
      switch (m["event"]) {
        case "locked":
        case "unlocked":
        case "pairing_removed":
        case "daemon_unavailable":
        // Phase 6 (PHASE6-IPC §3): content-free; the extension asks `rotation_pending_open`.
        case "rotation_open":
        // D72 (paste.md §8.5): content-free; an open popup asks `paste_list` again.
        case "pastes_changed":
          return { kind: "event", event: m["event"], state: null };
        case "state":
          return isStr(m["state"], 64) ? { kind: "event", event: "state", state: m["state"] } : OTHER;
        default:
          return OTHER;
      }
    default:
      return id !== null ? { kind: "response", id, payload: payloadOf(m) } : OTHER;
  }
}

// ---------------------------------------------------------------------------------------------------
// The account theme (data-model §2.9) over paired requests

/**
 * The theme in a `status` answer's payload (`{state, theme}`; `theme` is always sent by a desktop app
 * that knows themes): parsed like any stored value (malformed or unknown is the default "graphite"),
 * or null when there is none (an older desktop app): the worker then keeps its cached theme
 * (owner report 2026-11-19: a status without a theme never resets it).
 */
export function statusTheme(payload: unknown): ThemeId | null {
  const v = isObj(payload) ? payload["theme"] : undefined;
  return v === undefined || v === null ? null : parseTheme(v);
}

/** A `set_theme` answer's payload `{changed: bool}`, or null. */
export function setThemeChanged(payload: unknown): boolean | null {
  return isObj(payload) && typeof payload["changed"] === "boolean" ? payload["changed"] : null;
}

/** The error code a refused pairing is reported as to pages: `pair_refused_<reason>`. */
export function pairRefusalCode(reason: string | null): string {
  return (PAIR_REFUSAL_REASONS as readonly string[]).includes(reason ?? "") ? `pair_refused_${reason}` : "pair_refused";
}
