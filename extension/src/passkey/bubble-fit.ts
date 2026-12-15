// Where the in-page passkey bubble fits (content/passkey-bubble.ts). Pure, so the unit tests run it;
// the measured cases are in extension/README.md "Passkeys".

/** The bubble's size in CSS px (fixed: it never depends on what the vault holds). Board 14 E-InPage. */
export const BUBBLE_W = 340;
export const BUBBLE_H = 280;
/** Gap to the viewport's edges. */
export const BUBBLE_MARGIN = 12;

/** Why the bubble can't be shown here, or null when it can (pure: the unit tests feed it numbers). */
export function bubbleRefusal(f: { hasRoot: boolean; visibility: string; width: number; height: number }): string | null {
  if (!f.hasRoot) return "no_document";
  if (f.visibility !== "visible") return "hidden";
  if (f.width < BUBBLE_W + 2 * BUBBLE_MARGIN || f.height < BUBBLE_H + 2 * BUBBLE_MARGIN) return "too_small";
  return null;
}

/** Whether the inserted host got the bubble's full size (else the page hides it: not rendered). */
export function laidOut(r: { width: number; height: number }): boolean {
  return Math.round(r.width) >= BUBBLE_W && Math.round(r.height) >= BUBBLE_H;
}
