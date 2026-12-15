// What the content script offers in the page, from the worker's `content.fillState` answer. Pure.

import { type ThemeId, parseTheme } from "../shared/theme.js";
import { isBool, isInt, isObj, isStr } from "../shared/validate.js";

/** What the worker said this frame may offer inline. */
export interface Offer {
  readonly state: string;
  /** Plain (unflagged, non-sensitive) matches: only those are offered in the page (DC-7). */
  readonly inline: number;
  /** A TOTP code is waiting for this frame (after a login fill in this tab). */
  readonly otp: boolean;
  /** The account theme to draw the icon and frames in (parsed like any cached value; data-model §2.9). */
  readonly theme: ThemeId;
}

export function parseOffer(v: unknown): Offer | null {
  if (!isObj(v) || !isStr(v["state"], 32) || !isInt(v["inline"], 0, 10_000) || !isBool(v["otp"])) return null;
  return { state: v["state"], inline: v["inline"], otp: v["otp"], theme: parseTheme(v["theme"]) };
}

/**
 * Whether a field the user focused gets the icon. Pure. P4A-3: the same icon on every login and
 * one-time-code field whenever this browser is set up, whatever the lock state and whether anything
 * matches, so its presence tells the page nothing about the vault; the iframe (extension origin) says
 * what there is. The caller also requires a trusted user interaction with the field.
 */
export function iconFor(kind: "login" | "new" | "otp" | "identity" | "card" | null, offer: Offer | null): boolean {
  if (!offer || kind === null || kind === "new") return false;
  return offer.state !== "no_device";
}

