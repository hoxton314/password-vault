// The account head a freshly enrolled browser verified first (crypto.md §5.3, D105 (h), audit run 2).
// A fresh device has no remembered chain state, so its first sync accepts whatever validly signed
// state the server serves: the user is the only check. The setup tab's done screen shows the head's
// change number, time, writer device and key epoch, as the desktop app's enrolment screen does. The
// facts come from the core (WASM `VaultSession.firstVerifiedHead()`); nothing here is a secret.

import { fmtTime } from "./actions.js";
import { hasExactly, isB64Url, isInt, isObj, isStr } from "./validate.js";

export interface FirstHead {
  /** The account chain's `seq` of the head. */
  readonly seq: number;
  /** When the head was made, by its writer's clock (Unix ms). */
  readonly createdAtMs: number;
  /** The writer device's name (cleaned for display), or its id when the name isn't known. */
  readonly writerDevice: string;
  readonly userKeyEpoch: number;
}

/**
 * Above the head's facts on the done screen. The desktop app's sentence (pvault-desktop
 * `FRESH_DEVICE_CHECK`), with the place a browser is signed out from: the extension has no Devices
 * screen of its own.
 */
export const FRESH_DEVICE_CHECK =
  "The server sent the account's latest signed state. Check it matches what you expect (the last change you remember making). " +
  "If it looks older, the server may be serving an old copy: sign this browser out (Devices, on one of your other devices) and find out why before you use it.";

/** The WASM's JSON `{seq, created_at_ms, writer_device_id, user_key_epoch}`, or null when malformed. */
export function parseWasmHead(json: string): { seq: number; createdAtMs: number; writerDeviceId: string; userKeyEpoch: number } | null {
  let v: unknown;
  try {
    v = JSON.parse(json);
  } catch {
    return null;
  }
  if (!isObj(v) || !isInt(v["seq"]) || !isInt(v["created_at_ms"]) || !isB64Url(v["writer_device_id"], 64) || !isInt(v["user_key_epoch"], 0, 0xffff_ffff)) return null;
  return { seq: v["seq"], createdAtMs: v["created_at_ms"], writerDeviceId: v["writer_device_id"], userKeyEpoch: v["user_key_epoch"] };
}

/** A `FirstHead` as it crosses the extension's own messages, or null when malformed. */
export function parseFirstHead(v: unknown): FirstHead | null {
  if (!isObj(v) || !hasExactly(v, ["seq", "createdAtMs", "writerDevice", "userKeyEpoch"])) return null;
  if (!isInt(v["seq"]) || !isInt(v["createdAtMs"]) || !isStr(v["writerDevice"], 256, 1) || !isInt(v["userKeyEpoch"], 0, 0xffff_ffff)) return null;
  return { seq: v["seq"], createdAtMs: v["createdAtMs"], writerDevice: v["writerDevice"], userKeyEpoch: v["userKeyEpoch"] };
}

/** "12 345" (the desktop app's form for a change number). */
export function fmtRev(n: number): string {
  return String(n).replace(/\B(?=(\d{3})+$)/g, " ");
}

/** The facts under {@link FRESH_DEVICE_CHECK}, labelled as in the desktop app. */
export function headFacts(h: FirstHead): ReadonlyArray<readonly [label: string, value: string]> {
  return [
    ["Change", fmtRev(h.seq)],
    // Beyond what a Date holds (a malformed head): the number as it is, never a thrown error.
    ["Made at", h.createdAtMs <= 8.64e15 ? fmtTime(h.createdAtMs) : String(h.createdAtMs)],
    ["By device", h.writerDevice],
    ["Key epoch", String(h.userKeyEpoch)],
  ];
}
