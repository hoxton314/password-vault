// The popup header's status chip (board E-Popup): shape + colour + word, never colour alone. Pure.

import type { StateView } from "../shared/messages.js";
import type { Tone } from "./ui.js";

/** A screen that replaces the normal one: the server didn't answer an unlock, re-enrolment needed. */
export type Problem = "server" | "reenrol" | null;

export interface Chip {
  readonly text: string;
  readonly tone: Tone;
}

export function chipFor(view: StateView | null, problem: Problem): Chip {
  if (view === null) return { text: "Unreachable", tone: "dng" };
  if (problem === "server") return { text: "Unreachable", tone: "dng" };
  if (view.state === "no_device") return { text: "Not set up", tone: "idle" };
  const paired = view.mode === "paired";
  if (problem === "reenrol" || (!paired && view.state !== "unlocked" && view.reenrol)) return { text: "No session", tone: "att" };
  if (paired && (view.desktopLink === "not_running" || view.desktopLink === "not_recognised")) return { text: "No session", tone: "att" };
  if (view.state !== "unlocked") return { text: "Locked", tone: "idle" };
  if (paired && view.desktopLink !== "authenticated") return { text: "No session", tone: "att" };
  return { text: "Connected", tone: "ok" };
}

/** The header's host: the active tab's web host, or null for a non-web page. Pure. */
export function tabHostOf(url: string | undefined): string | null {
  if (!url) return null;
  try {
    const u = new URL(url);
    return u.protocol === "https:" || u.protocol === "http:" ? u.host : null;
  } catch {
    return null;
  }
}
