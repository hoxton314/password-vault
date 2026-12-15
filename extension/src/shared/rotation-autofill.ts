// Ordinary autofill while a login is being rotated (rotation-agent §2.6 steps 5 and 8, last paragraph;
// PHASE6-IPC §3 "Ordinary autofill during rotation", §4, §6.5). Pure rules, no browser APIs:
//
// - match rows (matches and siblings) carry `rotation: {in_progress, unconfirmed}` (absent = neither);
// - an item `in_progress` gets no "Update password?" prompt, so it doesn't race the rotation flow;
// - an item shown as *unconfirmed* offers both passwords, labelled "Current" / "New (unconfirmed)",
//   the latter through `fill_values` / `fillValues` with `which: "candidate"`.
//
// The candidate is never shown and never copied (P6E-6, lead decision 4; rotation-agent M4): it is only
// filled into the page.

import { hasExactly, isBool, isObj } from "./validate.js";

export interface RotationFlags {
  readonly in_progress: boolean;
  readonly unconfirmed: boolean;
}

export const NO_ROTATION: RotationFlags = { in_progress: false, unconfirmed: false };

/** `rotation` of a match entry: absent/null = not rotating; anything malformed is null (refused). */
export function parseRotationFlags(v: unknown): RotationFlags | null {
  if (v === undefined || v === null) return NO_ROTATION;
  if (!isObj(v) || !hasExactly(v, ["in_progress", "unconfirmed"]) || !isBool(v["in_progress"]) || !isBool(v["unconfirmed"])) return null;
  return { in_progress: v["in_progress"], unconfirmed: v["unconfirmed"] };
}

/** Which saved password a fill takes (`fill_values` `which`; absent = current). */
export type FillWhich = "current" | "candidate";

export function isFillWhich(v: unknown): v is FillWhich {
  return v === "current" || v === "candidate";
}

/** The labels of the two passwords of an unconfirmed item (handoff "Extension", rotation-agent §2.6 step 8). */
export const WHICH_LABEL: Readonly<Record<FillWhich, string>> = { current: "Current", candidate: "New (unconfirmed)" };

/** The passwords autofill offers for an entry: both when the change is unconfirmed, else the current one. */
export function fillChoices(e: { readonly rotation?: RotationFlags | undefined }): readonly FillWhich[] {
  return e.rotation?.unconfirmed === true ? ["current", "candidate"] : ["current"];
}

interface Flagged {
  readonly vault_id: string;
  readonly item_id: string;
  readonly rotation: RotationFlags;
}

/** The rotation flags of one item in a match result (matches, then siblings), or null if it isn't there. */
export function rotationOf(r: { readonly matches: readonly Flagged[]; readonly siblings: readonly Flagged[] }, vaultId: string, itemId: string): RotationFlags | null {
  const hit = (e: Flagged): boolean => e.vault_id === vaultId && e.item_id === itemId;
  return (r.matches.find(hit) ?? r.siblings.find(hit))?.rotation ?? null;
}

/** The ids and rotation flags of a match result's entries (anything without ids is left out). */
export function flaggedOf(r: unknown): { matches: Flagged[]; siblings: Flagged[] } {
  const list = (v: unknown): Flagged[] =>
    (Array.isArray(v) ? v : []).flatMap((x: unknown) =>
      isObj(x) && typeof x["vault_id"] === "string" && typeof x["item_id"] === "string"
        ? [{ vault_id: x["vault_id"], item_id: x["item_id"], rotation: parseRotationFlags(x["rotation"]) ?? NO_ROTATION }]
        : [],
    );
  return isObj(r) ? { matches: list(r["matches"]), siblings: list(r["siblings"]) } : { matches: [], siblings: [] };
}

/**
 * §2.6 last paragraph: an "update" decision for an item that is `in_progress` on this page is not
 * offered (no bar, no popup pending update). A new login is never suppressed.
 */
export function suppressUpdate(
  decision: { readonly action: string; readonly vault_id?: string; readonly item_id?: string },
  r: { readonly matches: readonly Flagged[]; readonly siblings: readonly Flagged[] },
): boolean {
  if (decision.action !== "update" || decision.vault_id === undefined || decision.item_id === undefined) return false;
  return rotationOf(r, decision.vault_id, decision.item_id)?.in_progress === true;
}
