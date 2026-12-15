// The in-page part of the inline suggestions (DC-7): a small trigger icon at the right edge of the
// focused login/OTP field and, after a trusted click on it, the extension-origin iframe (inline.html)
// placed under the field. Both live in a CLOSED shadow root on a host element of ours, so page scripts
// get no handle on the iframe's window. No secrets ever pass through here: the iframe gets its context
// from the service worker over its own port, after redeeming the one-time token we post into it.
//
// The page can still restyle or cover our host element; that is what the iframe's own visibility check
// (IntersectionObserver v2, ≥ 500 ms) is for, and why opening the iframe never fills anything.
//
// P4A-1: the iframe is placed once, at a fixed spot under the field, and never follows it: if the field
// or the iframe itself moves or changes size (scroll, resize, the page restyling either, checked every
// animation frame while it is open) the iframe closes, and the user reopens it. So the iframe's 500 ms
// of visibility are always 500 ms at the place the user clicks. The icon checks its own visibility
// before it opens anything: IntersectionObserver v2 on the icon (visible for ≥ 300 ms, so an icon the
// page holds at opacity 0 or under a click-through overlay doesn't open), plus, at the trusted click,
// our host's computed style and a hit test at the click point.
//
// Phase F0 (Tóth, DEF CON 33; in-page-guard.ts): the host's look is locked with `!important` inline
// declarations, the host sits in the top layer (Popover API), and everything closes when the page edits
// the host, fades/filters/transforms <html> or <body>, takes the host out of the top layer, or opens a
// top-layer element of its own that doesn't hold the field. The click on the icon must land on the icon
// with nothing of the page's above it, `pointer-events:none` boxes included (fill-visibility.ts
// `clickLandsOn`).

import { OBSERVER_DELAY_MS, VisibilityGate } from "../inline/visibility.js";
import * as platform from "../platform/index.js";
import { PATHS } from "../shared/constants.js";
import { markSvg } from "../shared/mark.js";
import { clickLandsOn } from "./fill-visibility.js";
import { foreignTopLayer, guardHost, lockHost, pageStyleOk, registerOwnUi, showOnTop, watchTopLayer } from "./in-page-guard.js";
import { IN_PAGE_E1, VIEWPORT_MARGIN, fitWidth, inPageTokens, onInPageThemeChange, viewportWidth } from "./in-page-style.js";

// Board 14 E-InPage: the icon and the iframe's frame use the C v2 tokens (in-page-style.ts).
const ICON = 26;
const MARK = 15;
export const IFRAME_W = 340;
export const IFRAME_H = 212;
const GAP = 4;
/** How long the icon must have been visible (IntersectionObserver v2) before a click opens the iframe. */
export const ICON_VISIBLE_MS = 300;

/**
 * The click point hits our icon and nothing of the page's is above our host there, invisible
 * (`pointer-events:none`) boxes and page top-layer elements included.
 */
function iconHit(host: HTMLElement, shadow: ShadowRoot, icon: HTMLElement, e: MouseEvent, anchor: Element | null): boolean {
  // Keyboard activation (Enter/Space on the focused icon) has no point; still no foreign top layer.
  const box = icon.getBoundingClientRect();
  if (e.detail === 0 && e.clientX === 0 && e.clientY === 0) return foreignTopLayer(anchor, [box]).length === 0;
  if (!clickLandsOn(host, { x: e.clientX, y: e.clientY }, anchor, box)) return false;
  const inner = shadow.elementFromPoint(e.clientX, e.clientY);
  return inner !== null && (inner === icon || icon.contains(inner));
}

/** The host's own box: a zero-size fixed box at the top left; the icon and the iframe are fixed inside. */
const HOST_CSS = "position:fixed;top:0;left:0;width:0;height:0;";

/** The suggestion iframe's width now, or null when it can't be fully inside the viewport (DV3-4). */
function frameWidth(): number | null {
  if (window.innerHeight < IFRAME_H + 2 * GAP) return null;
  return fitWidth(IFRAME_W, viewportWidth());
}

function rectKey(r: DOMRect): string {
  return [r.x, r.y, r.width, r.height].map((n) => Math.round(n)).join(",");
}

export interface InlineUiDeps {
  /** Asks the worker for a one-time token for this frame (`content.inlineOpen`), or null. */
  readonly openToken: () => Promise<string | null>;
  /** Called after the icon was clicked and the iframe is about to open, with the field it is for. */
  readonly onOpen: (field: HTMLInputElement) => void;
  /**
   * F4 (orchestrator 2026-11-22, D69): the frame is too small for the iframe (DV3-4). Called only after
   * a trusted icon click that passed F0's checks; true = handled elsewhere (the card preview opens in
   * the toolbar popup or a small extension window), false = fail closed as before.
   */
  readonly onTooSmall?: (field: HTMLInputElement) => boolean;
}

// P4A-3: one look for the icon whatever the lock or match state (it has no state classes at all). The
// colours are the account theme's (in-page-style.ts), the same on any site.
function css(): string {
  const T = inPageTokens();
  return `
:host { all: initial; }
.icon { position: fixed; box-sizing: border-box; width: ${ICON}px; height: ${ICON}px; padding: 0; margin: 0;
  display: flex; align-items: center; justify-content: center; border: 1px solid ${T["border-strong"]}; border-radius: ${T["r-sm"]};
  cursor: pointer; background: ${T.raised}; color: ${T.text}; z-index: 2147483647; box-shadow: none; }
.icon:hover { border-color: ${T.text}; }
.icon:focus-visible { outline: ${T["ring-w"]} ${T["ring-style"]} ${T.accent}; outline-offset: ${T["ring-off"]}; }
.icon svg { display: block; flex: 0 0 auto; }
iframe { position: fixed; box-sizing: border-box; border: 1px solid ${T["border-strong"]}; border-radius: ${T["r-md"]}; background: ${T.raised};
  color-scheme: dark; width: ${IFRAME_W}px; height: ${IFRAME_H}px; z-index: 2147483647; box-shadow: ${IN_PAGE_E1}; }
`;
}

export class InlineUi {
  private host: HTMLElement | null = null;
  private shadow: ShadowRoot | null = null;
  private style: HTMLStyleElement | null = null;
  private icon: HTMLButtonElement | null = null;
  private frame: HTMLIFrameElement | null = null;
  private field: HTMLInputElement | null = null;
  private raf = 0;
  private readonly iconGate = new VisibilityGate(ICON_VISIBLE_MS);
  private iconIo: IntersectionObserver | null = null;
  /** Where the field and the iframe were when the iframe opened (P4A-1). */
  private placed: { field: string; frame: string } | null = null;
  /** The host is in the top layer (false where the Popover API refused). */
  private onTop = false;
  private unguard: (() => void) | null = null;

  constructor(private readonly d: InlineUiDeps) {
    onInPageThemeChange(() => this.restyle());
    const reposition = (): void => this.schedulePosition();
    window.addEventListener("scroll", reposition, { capture: true, passive: true });
    window.addEventListener("resize", reposition, { passive: true });
    document.addEventListener(
      "mousedown",
      (e) => {
        if (!this.frame || !this.host) return;
        if (e.composedPath().includes(this.host)) return;
        this.closeFrame();
      },
      true,
    );
    document.addEventListener(
      "keydown",
      (e) => {
        if (e.key === "Escape" && this.frame) this.closeFrame();
      },
      true,
    );
  }

  /** Redraws the icon and the iframe's frame in the current theme (in-page-style.ts `setInPageTheme`). */
  restyle(): void {
    if (this.style) this.style.textContent = css();
  }

  /** The field the icon is on (or the iframe is for). */
  get anchor(): HTMLInputElement | null {
    return this.field;
  }

  get isOpen(): boolean {
    return this.frame !== null;
  }

  private ensureHost(): ShadowRoot {
    if (this.host && this.shadow && this.host.isConnected) return this.shadow;
    this.unguard?.();
    this.host?.remove();
    const host = document.createElement("pvault-inline");
    registerOwnUi(host);
    watchTopLayer();
    lockHost(host, HOST_CSS);
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = css();
    shadow.append(style);
    this.style = style;
    document.documentElement.append(host);
    this.onTop = showOnTop(host);
    this.host = host;
    this.shadow = shadow;
    this.unguard = guardHost(host, () => this.dropHost(), { onTop: this.onTop, anchor: () => this.field, surfaces: () => this.surfaces() });
    this.iconIo?.disconnect();
    this.iconIo = null;
    this.iconGate.reset();
    this.icon = null;
    this.frame = null;
    return shadow;
  }

  /** Shows the icon on `field` (moves it there if it is elsewhere). */
  showIcon(field: HTMLInputElement): void {
    const shadow = this.ensureHost();
    if (this.field !== field) this.closeFrame();
    this.field = field;
    if (!this.icon) {
      const b = document.createElement("button");
      b.className = "icon";
      b.type = "button";
      b.title = "Password Vault";
      b.setAttribute("aria-label", "Password Vault suggestions");
      b.append(markSvg({ size: MARK }));
      // Keep focus in the field when the icon is pressed.
      b.addEventListener("mousedown", (e) => e.preventDefault());
      b.addEventListener("click", (e) => {
        if (!e.isTrusted) return;
        e.preventDefault();
        e.stopPropagation();
        // P4A-1: the icon must really be seen where it is clicked.
        const why = !this.host ? "no_host" : !this.iconGate.interactive(Date.now()) ? "icon_gate" : !pageStyleOk(this.host, this.onTop) ? "page_style" : !iconHit(this.host, shadow, b, e, this.field) ? "hit_test" : "ok";
        // e2e marker (dev only): why the last icon click did or didn't count.
        if (__PVAULT_DEV__) document.documentElement.dataset["pvaultIconClick"] = why;
        if (why !== "ok") return;
        if (!this.frame && frameWidth() === null && this.field && this.d.onTooSmall?.(this.field)) {
          if (__PVAULT_DEV__) document.documentElement.dataset["pvaultFrameRefused"] = `popout ${window.innerWidth}x${window.innerHeight}`;
          return;
        }
        void this.toggleFrame();
      });
      shadow.append(b);
      this.icon = b;
      this.observeIcon(b);
    }
    this.devState();
    this.position();
  }

  private observeIcon(b: HTMLElement): void {
    this.iconIo?.disconnect();
    this.iconGate.reset();
    if (!("IntersectionObserver" in window)) return; // fail closed: the icon never opens
    const io = new IntersectionObserver(
      (entries) => {
        for (const x of entries) this.iconGate.update((x as IntersectionObserverEntry & { isVisible?: boolean }).isVisible, x.intersectionRatio, Date.now());
      },
      { threshold: [0, 0.99, 1], trackVisibility: true, delay: OBSERVER_DELAY_MS } as IntersectionObserverInit,
    );
    io.observe(b);
    this.iconIo = io;
  }

  private dropIcon(): void {
    this.iconIo?.disconnect();
    this.iconIo = null;
    this.iconGate.reset();
    this.icon?.remove();
    this.icon = null;
  }

  hideIcon(): void {
    if (this.frame) return; // the open iframe keeps its anchor
    this.icon?.remove();
    this.iconIo?.disconnect();
    this.iconIo = null;
    this.icon = null;
    this.field = null;
    this.devState();
  }

  /** Removes everything (the iframe and its port go with it). */
  close(): void {
    this.closeFrame();
    this.dropIcon();
    this.field = null;
    this.devState();
  }

  /** Where our icon and iframe are now (the guard closes them when a page popover opens over them). */
  private surfaces(): DOMRectReadOnly[] {
    const out: DOMRectReadOnly[] = [];
    if (this.icon) out.push(this.icon.getBoundingClientRect());
    if (this.frame) out.push(this.frame.getBoundingClientRect());
    return out;
  }

  /** The page interfered with our host (in-page-guard.ts): everything goes; the next focus builds a new host. */
  private dropHost(): void {
    this.close();
    this.unguard?.();
    this.unguard = null;
    this.host?.remove();
    this.host = null;
    this.shadow = null;
    this.style = null;
  }

  closeFrame(): void {
    this.frame?.remove();
    this.frame = null;
    this.placed = null;
    this.devState();
  }

  /**
   * F2 pick mode (pick-mode.ts): opens the iframe straight on `field` (no icon click), with a token
   * from `openToken` (the worker issues it only for a pending "Fix fields on this page").
   */
  async openOn(field: HTMLInputElement, openToken: () => Promise<string | null>): Promise<void> {
    this.ensureHost();
    this.closeFrame();
    this.dropIcon();
    this.field = field;
    await this.toggleFrame(openToken);
  }

  private async toggleFrame(openToken: () => Promise<string | null> = this.d.openToken): Promise<void> {
    if (this.frame) {
      this.closeFrame();
      return;
    }
    const field = this.field;
    if (!field) return;
    // Review DV3-4: the iframe stays inside the viewport (width capped at viewport − 24 px, fixed height);
    // where it can't, it isn't shown (fail closed; the toolbar popup has the same matches).
    if (frameWidth() === null) {
      // e2e marker (dev only): the frame's viewport can't hold the iframe (DV3-4, fail closed).
      if (__PVAULT_DEV__) document.documentElement.dataset["pvaultFrameRefused"] = `viewport ${window.innerWidth}x${window.innerHeight}`;
      return;
    }
    if (this.host && (!pageStyleOk(this.host, this.onTop) || foreignTopLayer(field, this.surfaces()).length > 0)) return;
    const token = await openToken();
    if (!token || this.field !== field || this.frame) return;
    const shadow = this.ensureHost();
    this.d.onOpen(field);
    const f = document.createElement("iframe");
    // With use_dynamic_url the browser hands content scripts a per-session URL for our WAR (DC-7).
    const src = platform.extensionUrl(PATHS.inline);
    f.src = src;
    f.title = "Password Vault suggestions";
    f.setAttribute("scrolling", "no");
    // Chromium hands out the dynamic URL but the frame commits at the static extension origin
    // (measured, Chromium 14x): post to both; postMessage drops it for any other origin, so the token
    // never reaches a document the page navigated the frame to.
    const targets = [...new Set([new URL(src).origin, platform.extensionOrigin()])];
    f.addEventListener(
      "load",
      () => {
        // The context is never in the URL: only this token, posted to the extension origin.
        for (const t of targets) f.contentWindow?.postMessage({ type: "pvault-inline-token", token }, t);
      },
      { once: true },
    );
    shadow.append(f);
    this.frame = f;
    this.placeFrame(field, f);
    this.devState();
  }

  /** Places the iframe once under (or above) the field and watches both until it closes (P4A-1). */
  private placeFrame(field: HTMLInputElement, f: HTMLIFrameElement): void {
    const r = field.getBoundingClientRect();
    const w = frameWidth();
    if (w === null) {
      this.closeFrame();
      return;
    }
    const below = r.bottom + GAP;
    const top = below + IFRAME_H <= window.innerHeight || r.top - GAP - IFRAME_H < 0 ? below : r.top - GAP - IFRAME_H;
    const left = Math.max(VIEWPORT_MARGIN, Math.min(r.left, viewportWidth() - w - VIEWPORT_MARGIN));
    f.style.width = `${w}px`;
    f.style.top = `${Math.round(top)}px`;
    f.style.left = `${Math.round(left)}px`;
    this.placed = { field: rectKey(r), frame: rectKey(f.getBoundingClientRect()) };
    const tick = (): void => {
      if (this.frame !== f || !this.placed) return;
      // A resized viewport that changes the width it may have counts as a move too (DV3-4).
      const look = this.host !== null && pageStyleOk(this.host, this.onTop) && foreignTopLayer(field, this.surfaces()).length === 0;
      if (!look || !field.isConnected || rectKey(field.getBoundingClientRect()) !== this.placed.field || rectKey(f.getBoundingClientRect()) !== this.placed.frame || frameWidth() !== w) {
        this.closeFrame();
        this.position();
        return;
      }
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }

  private schedulePosition(): void {
    if (this.raf) return;
    this.raf = requestAnimationFrame(() => {
      this.raf = 0;
      this.position();
    });
  }

  private position(): void {
    const field = this.field;
    if (!field) return;
    if (!field.isConnected) {
      this.close();
      return;
    }
    const r = field.getBoundingClientRect();
    if (this.icon) {
      const top = `${Math.round(r.top + (r.height - ICON) / 2)}px`;
      const left = `${Math.round(r.right - ICON - 6)}px`;
      if (this.icon.style.top !== top || this.icon.style.left !== left) {
        this.icon.style.top = top;
        this.icon.style.left = left;
        // A moved icon has to be seen at its new place first (P4A-1).
        this.iconGate.moved(Date.now());
      }
    }
    // The open iframe is never moved: placeFrame's watch closes it when the field moves.
  }

  private devState(): void {
    if (__PVAULT_DEV__) {
      document.documentElement.dataset["pvaultInline"] = this.frame ? "open" : this.icon ? "icon" : "none";
    }
  }
}
