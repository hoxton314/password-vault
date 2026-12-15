// Popup building blocks on the C v2 classes (static/c2/base.css, board 14 E-Popup): icons, status
// shapes, buttons, avatars, the confirm sheet (one open at a time; Esc closes it) and error text.
// DOM via createElement/textContent only (TM-R27).

import { el, errorText, replace } from "../shared/dom.js";

const NS = "http://www.w3.org/2000/svg";

/** Stroke icons on the 20-unit grid (the board's paths, same grid as crates/pvault-ui icons). */
export const ICON = {
  lock: "M4.25 9h11.5v8.25H4.25ZM6.75 9V6.25a3.25 3.25 0 0 1 6.5 0V9",
  search: "M8.75 14.5a5.75 5.75 0 1 0 0-11.5 5.75 5.75 0 0 0 0 11.5ZM13 13l4.25 4.25",
  back: "M12 5.5 7.5 10 12 14.5",
  fill: "M3 16.25h14M10 3v9M6.5 8.5 10 12l3.5-3.5",
} as const;

export function icon(d: string, size = 16, stroke = 1.7): SVGSVGElement {
  const s = document.createElementNS(NS, "svg");
  s.setAttribute("viewBox", "0 0 20 20");
  s.setAttribute("width", String(size));
  s.setAttribute("height", String(size));
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", String(stroke));
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(NS, "path");
  p.setAttribute("d", d);
  s.append(p);
  return s;
}

export type Tone = "ok" | "idle" | "att" | "dng";

/** Status is shape + colour, never colour alone: attention triangle, danger square, circle otherwise. */
export function shape(kind: Tone): HTMLSpanElement {
  return el("span", { class: `c-shape ${kind}`, attrs: { "aria-hidden": "true" } });
}

export function kbd(text: string): HTMLSpanElement {
  return el("span", { class: "c-kbd", text, attrs: { "aria-hidden": "true" } });
}

export type BtnKind = "pri" | "sec" | "ghost" | "quiet" | "dng";

export function btn(text: string, testid: string, onClick: () => void, kind: BtnKind = "sec", size: "sm" | "" | "lg" = "sm", key?: string): HTMLButtonElement {
  const cls = ["c-btn", kind === "sec" ? "" : kind, size].filter(Boolean).join(" ");
  return el(
    "button",
    { class: cls, attrs: { type: "button", "data-testid": testid, ...(key ? { "aria-keyshortcuts": key } : {}) }, on: { click: onClick } },
    el("span", { text }),
    key ? kbd(key) : null,
  );
}

/** Avatar tile: the title's first letter, hue picked from the item id (display only, stable). */
export function avatar(title: string, seed: string, small = false): HTMLSpanElement {
  let h = 0;
  for (let i = 0; i < seed.length; i++) h = (h * 31 + seed.charCodeAt(i)) >>> 0;
  const letter = (title.trim()[0] ?? "?").toUpperCase();
  return el("span", { class: `c-av id${(h % 6) + 1}${small ? " sm" : ""}`, text: letter, attrs: { "aria-hidden": "true" } });
}

/** A one-line status under a control: muted, or an error (role=alert). */
export function note(text: string, kind: "muted" | "danger" | "safe" = "muted", testid?: string): HTMLParagraphElement {
  return el("p", {
    class: `c-hint p-note${kind === "danger" ? " dng" : kind === "safe" ? " safe" : ""}`,
    text,
    attrs: { role: kind === "danger" ? "alert" : "status", ...(testid ? { "data-testid": testid } : {}) },
  });
}

/** Error text, with the popup's own words for the daemon's `open_app` answers. */
export function popupErrorText(code: string): string {
  if (code === "unsupported") return "Open Password Vault yourself.";
  if (code === "busy") return "Asked a moment ago.";
  return errorText(code);
}

// ---------------------------------------------------------------------------------------------------
// Sheets (confirm dialogs inside the popup). One at a time; Esc closes the open one.

let closer: (() => void) | null = null;

/** Registers the open sheet's close function (null: none open). */
export function setSheet(close: (() => void) | null): void {
  closer = close;
}

/** Closes the open sheet, if any; true when one was closed (Esc). */
export function closeSheet(): boolean {
  const c = closer;
  closer = null;
  if (!c) return false;
  c();
  return true;
}

/** A confirm sheet inside `slot`: first line in attention, the primary button runs `onYes`. */
export function sheet(slot: HTMLElement, lines: string[], yes: string, onYes: () => void, testid: string): void {
  const close = (): void => {
    replace(slot);
    if (closer === close) closer = null;
  };
  const cancel = btn("Cancel", `${testid}-no`, close, "quiet");
  const yesBtn = btn(yes, `${testid}-yes`, () => {
    if (closer === close) closer = null;
    onYes();
  }, "pri");
  replace(
    slot,
    el(
      "div",
      { class: "c-surf p-sheet", attrs: { role: "alertdialog", "aria-label": lines[0] ?? yes, "data-testid": testid } },
      ...lines.map((t, i) => el("p", { class: i === 0 ? "p-sheet-t" : "p-sheet-p", text: t })),
      el("div", { class: "c-hstack p-sheet-actions" }, cancel, yesBtn),
    ),
  );
  setSheet(close);
  // Focus Cancel, never the confirm: an Enter that opened the sheet (or a held, repeating one) must not
  // also confirm it (TM-R25, D49, sibling fill need a deliberate second choice).
  cancel.focus();
}
