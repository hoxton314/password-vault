// F2 pick mode (form-fill.md §10.5, "Fix fields on this page"): the popup asked the worker, the worker
// asked this frame. Every visible candidate field gets an outline of ours on top of it; a trusted click
// on one (that lands on our outline, with nothing of the page's above it) hands that field to the
// teach view, which opens in the inline iframe like the suggestions do. One pick, then it ends; Esc,
// 60 s, navigation (the document goes) and lock (`fill.pickEnd`) end it too.
//
// Phase F0 rules (in-page-guard.ts): our host in a closed shadow root, its look locked with
// `!important`, in the top layer, guarded; the page editing it, fading <html>/<body> or opening a
// top-layer element over it ends pick mode. The page never gets a handle on our outlines; the click
// itself lands on our element, never on the page's field.

import { clickLandsOn } from "./fill-visibility.js";
import { buildScan } from "./form-record.js";
import { foreignTopLayer, guardHost, lockHost, pageStyleOk, registerOwnUi, showOnTop, watchTopLayer } from "./in-page-guard.js";
import { inPageTokens } from "./in-page-style.js";

/** How long pick mode stays on without a pick. */
export const PICK_MS = 60_000;

const HOST_CSS = "position:fixed;top:0;left:0;width:0;height:0;";

function css(): string {
  const T = inPageTokens();
  return `
:host { all: initial; }
.box { position: fixed; box-sizing: border-box; margin: 0; padding: 0; background: transparent; cursor: pointer;
  border: 2px solid ${T.accent}; border-radius: ${T["r-sm"]}; z-index: 2147483647; }
.box:hover, .box:focus-visible { background: color-mix(in srgb, ${T.accent} 18%, transparent); outline: none; }
.bar { position: fixed; top: 8px; left: 50%; transform: translateX(-50%); box-sizing: border-box; padding: 6px 12px;
  background: ${T.raised}; color: ${T.text}; border: 1px solid ${T["border-strong"]}; border-radius: ${T["r-md"]};
  font: 13px/1.3 system-ui, sans-serif; z-index: 2147483647; white-space: nowrap; }
`;
}

export class PickMode {
  private host: HTMLElement | null = null;
  private boxes: Array<{ box: HTMLButtonElement; field: HTMLInputElement }> = [];
  private timer: ReturnType<typeof setTimeout> | null = null;
  private raf = 0;
  private unguard: (() => void) | null = null;
  private readonly onKey = (e: KeyboardEvent): void => {
    if (e.key === "Escape" && this.active) {
      e.preventDefault();
      e.stopPropagation();
      this.stop();
    }
  };

  constructor(private readonly onPick: (field: HTMLInputElement) => void) {}

  get active(): boolean {
    return this.host !== null;
  }

  /** Outlines the frame's visible candidate fields; false when there are none here. */
  start(): boolean {
    this.stop();
    const scan = buildScan(document);
    const fields: HTMLInputElement[] = [];
    scan.record.groups.forEach((g, gi) => g.fields.forEach((f, fi) => { const c = scan.inputs[gi]![fi]!; if (f.visible && c instanceof HTMLInputElement) fields.push(c); }));
    if (fields.length === 0) return false;
    const host = document.createElement("pvault-pick");
    registerOwnUi(host);
    watchTopLayer();
    lockHost(host, HOST_CSS);
    const shadow = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = css();
    shadow.append(style);
    const bar = document.createElement("div");
    bar.className = "bar";
    bar.setAttribute("role", "status");
    bar.textContent = "Click the field to fix · Esc to cancel";
    shadow.append(bar);
    document.documentElement.append(host);
    const onTop = showOnTop(host);
    this.host = host;
    for (const field of fields) {
      const box = document.createElement("button");
      box.className = "box";
      box.type = "button";
      box.setAttribute("aria-label", "Fix this field");
      box.addEventListener("mousedown", (e) => e.preventDefault());
      box.addEventListener("click", (e) => {
        if (!e.isTrusted || this.host !== host) return;
        e.preventDefault();
        e.stopPropagation();
        const r = box.getBoundingClientRect();
        // F0: our outline really is what was clicked, nothing of the page's above it or over us.
        if (!pageStyleOk(host, onTop) || foreignTopLayer(field, [r]).length > 0) return;
        if (e.detail !== 0 || e.clientX !== 0 || e.clientY !== 0) {
          if (!clickLandsOn(host, { x: e.clientX, y: e.clientY }, field, r)) return;
          const inner = shadow.elementFromPoint(e.clientX, e.clientY);
          if (inner !== box) return;
        }
        if (!field.isConnected) return this.stop();
        this.stop();
        this.onPick(field);
      });
      shadow.append(box);
      this.boxes.push({ box, field });
    }
    this.unguard = guardHost(host, () => this.stop(), { onTop, surfaces: () => this.boxes.map((b) => b.box.getBoundingClientRect()) });
    document.addEventListener("keydown", this.onKey, true);
    this.timer = setTimeout(() => this.stop(), PICK_MS);
    this.place();
    if (__PVAULT_DEV__) document.documentElement.dataset["pvaultPick"] = String(fields.length);
    return true;
  }

  /** Keeps every outline on its field while pick mode is on (scroll, layout changes). */
  private place(): void {
    if (!this.host) return;
    for (const { box, field } of this.boxes) {
      const r = field.getBoundingClientRect();
      box.hidden = !field.isConnected || r.width === 0 || r.height === 0;
      box.style.top = `${Math.round(r.top) - 2}px`;
      box.style.left = `${Math.round(r.left) - 2}px`;
      box.style.width = `${Math.round(r.width) + 4}px`;
      box.style.height = `${Math.round(r.height) + 4}px`;
    }
    this.raf = requestAnimationFrame(() => this.place());
  }

  stop(): void {
    if (this.raf) cancelAnimationFrame(this.raf);
    this.raf = 0;
    if (this.timer !== null) clearTimeout(this.timer);
    this.timer = null;
    this.unguard?.();
    this.unguard = null;
    document.removeEventListener("keydown", this.onKey, true);
    this.host?.remove();
    this.host = null;
    this.boxes = [];
    if (__PVAULT_DEV__) delete document.documentElement.dataset["pvaultPick"];
  }
}
