// The passkey confirm window's guards (review P4C-2, concern C2). Pure, so the unit tests run them.
//
// - Arming: the window's action buttons ("Sign in" / "Save passkey", "Use another device") work only
//   after the window has been focused and visible for ARM_DELAY_MS without a break, and are off again
//   the moment it loses focus or is hidden (as browsers do for permission prompts). A keypress meant
//   for the page the owner was typing in can't land on an armed button: nothing is focused by default
//   and nothing is armed in the first ARM_DELAY_MS.
// - Page-controlled text (`user.name`, item titles that may come from `rp.name`, vault names) is shown
//   with textContent only, without control, bidi or zero-width characters, and cut to a length.

/** How long the window must be focused and visible before its buttons work. */
export const ARM_DELAY_MS = 600;

export class Arming {
  private since: number | null = null;

  constructor(private readonly delayMs = ARM_DELAY_MS) {}

  /** Feeds the state at `now` (ms); returns whether the buttons may work. */
  update(now: number, focusedAndVisible: boolean): boolean {
    if (!focusedAndVisible) {
      this.since = null;
      return false;
    }
    if (this.since === null) this.since = now;
    return now - this.since >= this.delayMs;
  }
}

// C0/C1 controls, ALM, zero-width and joiners, bidi embeddings/overrides/isolates, word joiner and
// invisible operators, BOM.
const HIDDEN = /[\u0000-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g;

/** Page-controlled text for display: no hidden or direction-changing characters, at most `max` characters. */
export function displayText(s: string, max = 64): string {
  const clean = s.replace(/\s+/g, " ").replace(HIDDEN, "").replace(/ {2,}/g, " ").trim();
  const chars = Array.from(clean);
  return chars.length <= max ? clean : `${chars.slice(0, max - 1).join("")}…`;
}
