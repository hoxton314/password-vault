// The popup's copy status bar (board E-Popup, item quick view; lead decision 4): "Password copied ·
// clears in 27 s" with a ring that empties, and "Clear now" (`clipboard.clear` → the offscreen
// document's `clipboardClear`, the same no-network clear a lock does first, P4A-5). The countdown is
// display only: the 30 s clear itself runs in the offscreen document (D22) whether or not the popup
// stays open. Also carries the view's other one-line messages (errors, "Filled.").

import { request } from "../shared/client.js";
import { CLIPBOARD_CLEAR_MS } from "../shared/constants.js";
import { el } from "../shared/dom.js";
import { isInt, isObj } from "../shared/validate.js";
import { popupErrorText } from "./ui.js";

const NS = "http://www.w3.org/2000/svg";
const RING = 2 * Math.PI * 6;

/** The clear delay a copy reply names (`{clearInMs}`), else the D22 default. */
export function clearInMsOf(result: unknown): number {
  return isObj(result) && isInt(result["clearInMs"], 1_000, 600_000) ? result["clearInMs"] : CLIPBOARD_CLEAR_MS;
}

/** "Password copied · clears in 27 s". Pure. */
export function copiedText(what: string, secondsLeft: number): string {
  return `${what} copied · clears in ${Math.max(0, Math.ceil(secondsLeft))} s`;
}

export class CopyStatus {
  readonly el: HTMLElement;
  private readonly text: HTMLSpanElement;
  private readonly ring: SVGCircleElement;
  private readonly ringSvg: SVGSVGElement;
  private readonly clear: HTMLButtonElement;
  private timer: ReturnType<typeof setInterval> | null = null;

  /** `idle`: the text shown before anything was copied (null = the bar stays hidden until then). */
  constructor(private readonly idle: string | null, testid = "copy-status") {
    this.ringSvg = document.createElementNS(NS, "svg");
    this.ringSvg.setAttribute("viewBox", "0 0 16 16");
    this.ringSvg.setAttribute("width", "12");
    this.ringSvg.setAttribute("height", "12");
    this.ringSvg.setAttribute("aria-hidden", "true");
    const track = document.createElementNS(NS, "circle");
    this.ring = document.createElementNS(NS, "circle");
    for (const c of [track, this.ring]) {
      c.setAttribute("cx", "8");
      c.setAttribute("cy", "8");
      c.setAttribute("r", "6");
      c.setAttribute("fill", "none");
      c.setAttribute("stroke-width", "3");
    }
    track.setAttribute("class", "p-ring-track");
    this.ring.setAttribute("class", "p-ring");
    this.ring.setAttribute("transform", "rotate(-90 8 8)");
    this.ringSvg.append(track, this.ring);
    this.text = el("span", { class: "p-status-text", attrs: { "data-testid": `${testid}-text` } });
    this.clear = el("button", {
      class: "c-btn quiet sm p-link",
      text: "Clear now",
      attrs: { type: "button", "data-testid": "clear-now" },
      on: { click: () => void this.clearNow() },
    });
    this.el = el("div", { class: "p-status", attrs: { role: "status", "data-testid": testid } }, el("span", { class: "p-status-l" }, this.ringSvg, this.text), this.clear);
    this.reset();
  }

  private stop(): void {
    if (this.timer !== null) clearInterval(this.timer);
    this.timer = null;
  }

  private reset(): void {
    this.stop();
    this.ringSvg.style.display = "none";
    this.clear.hidden = true;
    this.text.textContent = this.idle ?? "";
    this.el.hidden = this.idle === null;
    this.el.classList.remove("dng");
  }

  /** A copy went through: count down to the clear. */
  copied(what: string, clearInMs: number): void {
    this.stop();
    const until = Date.now() + clearInMs;
    this.el.hidden = false;
    this.el.classList.remove("dng");
    this.ringSvg.style.display = "";
    this.clear.hidden = false;
    const tick = (): void => {
      const left = (until - Date.now()) / 1000;
      if (left <= 0) {
        this.reset();
        this.text.textContent = "Clipboard cleared.";
        return;
      }
      this.text.textContent = copiedText(what, left);
      this.ring.setAttribute("stroke-dasharray", `${(RING * left * 1000) / clearInMs} ${RING}`);
    };
    tick();
    this.timer = setInterval(tick, 250);
  }

  /** Any other message (an error code is turned into text). */
  say(text: string, error = false): void {
    this.reset();
    this.el.hidden = false;
    this.el.classList.toggle("dng", error);
    this.text.textContent = text;
  }

  error(code: string): void {
    this.say(popupErrorText(code), true);
  }

  async clearNow(): Promise<void> {
    const r = await request({ type: "clipboard.clear" });
    if (r.ok) {
      this.reset();
      this.el.hidden = false;
      this.text.textContent = "Clipboard cleared.";
    } else this.error(r.error);
  }

  dispose(): void {
    this.stop();
  }
}
