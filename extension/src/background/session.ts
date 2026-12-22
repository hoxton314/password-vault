// The extension's session state machine (BRIEF-P4; crypto §11; D22; TM-R19). Pure.
//
//   no_device ──enrolled──▶ unlocked
//   locked ──reenrolled──▶ unlocked   (set up again after reenrol_required, P4B-1)
//   locked ──unlock_start──▶ unlocking ──unlock_ok──▶ unlocked
//   locked ──paired_unlocked──▶ unlocked   (D65: the paired daemon unlocked; lock follows it)
//                              └──unlock_failed──▶ locked
//   any ──lock(reason)──▶ locked (no_device if there is no device)
//   any ──device_removed──▶ no_device
//
// The state is mirrored in `chrome.storage.session` (SessionMirror) so a restarted service worker knows
// it; the mirror never holds a secret. Keys live only in the offscreen document's WASM instance, so a
// mirror saying "unlocked" while no offscreen document exists means the keys are gone: lock.

import type { SessionStateName } from "../shared/messages.js";
import { hasExactly, isInt, isObj, isStr } from "../shared/validate.js";

export type LockReason =
  | "user"
  | "idle"
  | "screen_locked"
  | "daemon_locked"
  | "offscreen_gone"
  | "server_ip_mismatch"
  | "session_ended"
  | "unlock_failed"
  | "reauth_locked"
  // D65 paired mode
  | "mode_switch"
  | "unpaired"
  | "pairing_removed"
  /** D65B-3: the owner locked here, but the desktop app didn't confirm its own lock. */
  | "user_desktop_not_locked";

export type SessionState =
  | { readonly name: "no_device" }
  | { readonly name: "locked"; readonly reason: LockReason | null }
  | { readonly name: "unlocking" }
  | { readonly name: "unlocked"; readonly username: string; readonly since: number };

export type SessionEvent =
  | { readonly type: "enrolled"; readonly username: string; readonly now: number }
  | { readonly type: "reenrolled"; readonly username: string; readonly now: number }
  | { readonly type: "unlock_start" }
  | { readonly type: "unlock_ok"; readonly username: string; readonly now: number }
  | { readonly type: "unlock_failed" }
  | { readonly type: "lock"; readonly reason: LockReason }
  /** D65: paired mode follows the daemon: unlocked exactly while the authenticated daemon is. */
  | { readonly type: "paired_unlocked"; readonly label: string; readonly now: number }
  | { readonly type: "device_removed" };

/** What `chrome.storage.session` holds: UI state only (crypto §11). */
export interface SessionMirror {
  readonly state: "unlocking" | "unlocked";
  readonly username: string | null;
  readonly since: number;
}

export function parseMirror(v: unknown): SessionMirror | null {
  if (!isObj(v) || !hasExactly(v, ["state", "username", "since"])) return null;
  if (v["state"] !== "unlocking" && v["state"] !== "unlocked") return null;
  if (v["username"] !== null && !isStr(v["username"], 256)) return null;
  if (!isInt(v["since"])) return null;
  return v as unknown as SessionMirror;
}

/** The state a (re)started service worker is in. */
export function initialState(hasDevice: boolean, mirror: SessionMirror | null, offscreenAlive: boolean): SessionState {
  if (!hasDevice) return { name: "no_device" };
  if (mirror?.state === "unlocked" && mirror.username !== null) {
    return offscreenAlive
      ? { name: "unlocked", username: mirror.username, since: mirror.since }
      : { name: "locked", reason: "offscreen_gone" };
  }
  // An unlock in flight when the worker died can't be resumed: its caller is gone.
  if (mirror?.state === "unlocking") return { name: "locked", reason: offscreenAlive ? null : "offscreen_gone" };
  return { name: "locked", reason: null };
}

/** The next state, or null if the event isn't valid in this state. */
export function transition(s: SessionState, e: SessionEvent, hasDevice: boolean): SessionState | null {
  switch (e.type) {
    case "enrolled":
      return s.name === "no_device" ? { name: "unlocked", username: e.username, since: e.now } : null;
    case "reenrolled":
      return s.name === "locked" ? { name: "unlocked", username: e.username, since: e.now } : null;
    case "unlock_start":
      return s.name === "locked" ? { name: "unlocking" } : null;
    case "unlock_ok":
      return s.name === "unlocking" ? { name: "unlocked", username: e.username, since: e.now } : null;
    case "unlock_failed":
      return s.name === "unlocking" ? { name: "locked", reason: null } : null;
    case "paired_unlocked":
      return s.name === "locked" ? { name: "unlocked", username: e.label, since: e.now } : null;
    case "lock":
      if (!hasDevice) return { name: "no_device" };
      return { name: "locked", reason: e.reason };
    case "device_removed":
      return { name: "no_device" };
  }
}

/** The mirror to store for a state; null = clear `storage.session` (every locked state). */
export function mirrorOf(s: SessionState): SessionMirror | null {
  switch (s.name) {
    case "unlocking":
      return { state: "unlocking", username: null, since: 0 };
    case "unlocked":
      return { state: "unlocked", username: s.username, since: s.since };
    default:
      return null;
  }
}

/** Whether entering `next` from `prev` is a lock that must wipe (storage.session.clear + close offscreen). */
export function isWipe(prev: SessionState, next: SessionState): boolean {
  const live = (x: SessionState): boolean => x.name === "unlocked" || x.name === "unlocking";
  return live(prev) && !live(next);
}

export function stateName(s: SessionState): SessionStateName {
  return s.name;
}

export interface Badge {
  readonly text: string;
  readonly color: string;
}

/** Toolbar badge per state (internal development note: locked / unlocked / attention). Placeholder look. */
export function badgeFor(s: SessionState, alert: string | null, missed = false): Badge {
  if (alert !== null) return { text: "!", color: "#F06464" };
  switch (s.name) {
    case "no_device":
      return { text: "set", color: "#46505E" };
    case "locked":
      return { text: "off", color: "#46505E" };
    case "unlocking":
      return { text: "…", color: "#46505E" };
    case "unlocked":
      // A login submitted while locked wasn't saved: the popup says which site (form-fill.md §13.1).
      if (missed) return { text: "save", color: "#3FC6D6" };
      return { text: "", color: "#3FC6D6" };
  }
}
