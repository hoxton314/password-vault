// Building blocks of the setup tab (design v3, board 14 E-Setup): the eyebrow / title / lead head of
// each screen, banners, the "what next" list and one ticking timer per screen. Classes are the c-*
// components (static/c2/base.css) plus the su-* layout in static/pages/setup.css. DOM via el() only.

import { el, replace } from "../shared/dom.js";

/** Eyebrow colour: neutral, attention (amber triangle family) or danger (red square family). */
export type Tone = "plain" | "att" | "dng";

export interface ScreenHead {
  readonly eyebrow: string;
  readonly title: string;
  readonly lead?: string | null;
  readonly tone?: Tone;
  /** data-testid of the screen. */
  readonly testid?: string;
  /** Extra attributes (data-error, …). */
  readonly attrs?: Readonly<Record<string, string>>;
}

type Child = Node | string | null | undefined | false;

let ticker: ReturnType<typeof setInterval> | null = null;

/** Stops the current screen's timer (each screen has at most one). */
export function stopTicker(): void {
  if (ticker !== null) clearInterval(ticker);
  ticker = null;
}

/** Runs `fn` now and once a second until it returns false or the screen changes. */
export function tick(fn: () => boolean): void {
  stopTicker();
  if (!fn()) return;
  const t = setInterval(() => {
    if (!fn() && ticker === t) stopTicker();
  }, 1_000);
  ticker = t;
}

/** One screen: head (eyebrow, title, lead) then the body. Replaces whatever `root` showed. */
export function show(root: Element, h: ScreenHead, ...body: Child[]): HTMLElement {
  stopTicker();
  const tone = h.tone ?? "plain";
  const node = el(
    "section",
    { class: "su-screen", attrs: { ...(h.testid ? { "data-testid": h.testid } : {}), ...(h.attrs ?? {}) } },
    el(
      "div",
      { class: "su-head" },
      el("span", { class: `su-eye${tone === "plain" ? "" : ` ${tone}`}`, text: h.eyebrow, attrs: { "data-testid": "setup-eyebrow" } }),
      el("h1", { class: "su-title", text: h.title }),
      h.lead ? el("p", { class: "su-lead", text: h.lead }) : null,
    ),
    ...body,
  );
  replace(root, node);
  document.title = `${h.title} · Password Vault`;
  return node;
}

/**
 * A banner: attention (amber triangle), danger (red square) or safe (teal circle). Danger and attention
 * banners are `role=alert` unless `role` says otherwise; the shape has no text, so the role's text is
 * exactly `text`.
 */
export function banner(kind: "att" | "dng" | "safe", text: string, opts: { testid?: string; role?: string } = {}): HTMLDivElement {
  const role = opts.role ?? (kind === "safe" ? "status" : "alert");
  return el(
    "div",
    { class: `c-ban ${kind} su-ban`, attrs: opts.testid ? { "data-testid": opts.testid } : {} },
    el("span", { class: `c-shape ${kind}`, attrs: { "aria-hidden": "true" } }),
    el("span", { class: "c-ban-body", text, attrs: { role } }),
  );
}

/** A quiet progress line ("Checking your master password…"). */
export function progress(text: string): HTMLParagraphElement {
  return el("p", { class: "su-progress", text, attrs: { role: "status" } });
}

/** The "what next" list after setup or pairing. Board decision 2: no keyboard-shortcut line. */
export function nextSteps(): HTMLUListElement {
  return el(
    "ul",
    { class: "su-next", attrs: { "data-testid": "setup-next" } },
    el("li", { text: "Pin the extension: puzzle icon › pin Password Vault" }),
    el("li", { text: "Click the key icon on any login page" }),
  );
}

/** "Close this tab" (the tab was opened by the extension, so the page may close itself). */
export function closeTabButton(): HTMLButtonElement {
  return el("button", {
    class: "c-btn lg",
    text: "Close this tab",
    attrs: { type: "button", "data-testid": "setup-close" },
    on: { click: () => window.close() },
  });
}

/** A primary button with the board's key hint chip. */
export function primary(text: string, key: string | null, attrs: Readonly<Record<string, string>>): HTMLButtonElement {
  return el("button", { class: "c-btn pri lg", attrs }, text, key ? el("span", { class: "c-kbd", text: key, attrs: { "aria-hidden": "true" } }) : null);
}

/** A row of buttons. */
export function actions(...buttons: Child[]): HTMLDivElement {
  return el("div", { class: "su-actions" }, ...buttons);
}

/** "M:SS" for a number of seconds (never negative). */
export function mmss(seconds: number): string {
  const s = Math.max(0, Math.ceil(seconds));
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
}
