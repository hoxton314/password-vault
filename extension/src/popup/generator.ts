// Popup: the password generator (board E-Popup "Generator"; lead decisions 4 and 5). Random (length
// 12–64, default the core's 24) or Passphrase (words, default 7 = the core's MP default, D33); no PIN
// mode (decision 5: the core's digits-only preset never goes below 64 bits). The strength line is the
// binding's own `entropyBits`. Again / Copy (cleared after 30 s by the offscreen document, D22; "Clear
// now" through the same path) / "Fill new password" (the top frame's focused or new-password fields;
// the value is then stashed as a pending save for the tab, so the next submit prompts Save with it).

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { isObj, isStr } from "../shared/validate.js";
import { CopyStatus, clearInMsOf } from "./copy-status.js";
import { ICON, btn, icon } from "./ui.js";

/** pvault-core generator::DEFAULT_LENGTH. */
export const DEFAULT_LENGTH = 24;
export const MIN_LENGTH = 12;
export const MAX_LENGTH = 64;
/** pvault-core generator::MP_DICEWARE_WORDS. */
export const DEFAULT_WORDS = 7;
export const MIN_WORDS = 3;
/** pvault-wasm generate_passphrase accepts 1..=32. */
export const MAX_WORDS = 12;

export type GenMode = "password" | "passphrase";

/** Clamps a slider value into range (the page could be tampered with only by us, but keep it total). */
export function clampInt(v: number, min: number, max: number, fallback: number): number {
  return Number.isInteger(v) ? Math.min(max, Math.max(min, v)) : fallback;
}

/** "≈ 150 bits" from the binding's entropy, or "" when it didn't say. Pure. */
export function bitsText(bits: unknown): string {
  return typeof bits === "number" && Number.isFinite(bits) && bits > 0 ? `≈ ${Math.floor(bits)} bits` : "";
}

/** A generated value as nodes: digits and symbols coloured (C v2 secret colours), letters plain. */
export function secretSpans(value: string): Node[] {
  const out: Node[] = [];
  for (const ch of value) {
    if (/[0-9]/.test(ch)) out.push(el("span", { class: "sd", text: ch }));
    else if (/[A-Za-z]/.test(ch)) out.push(document.createTextNode(ch));
    else out.push(el("span", { class: "ss", text: ch }));
  }
  return out;
}

export interface GeneratorView {
  readonly node: HTMLElement;
  focus(): void;
  dispose(): void;
}

export function generatorView(back: () => void): GeneratorView {
  let mode: GenMode = "password";
  let value = "";
  const out = el("output", { class: "c-well c-secret p-gen-value", attrs: { "data-testid": "gen-value", "aria-live": "polite", "aria-label": "Generated password" } });
  const status = new CopyStatus(null, "gen-note");
  const size = el("input", { class: "p-range", attrs: { type: "range", "data-testid": "gen-length", "aria-label": "Length" } });
  const sizeLabel = el("span", {});
  const bits = el("span", { class: "c-mono p-bits", attrs: { "data-testid": "gen-bits" } });
  const modeBtn = (m: GenMode, text: string): HTMLButtonElement =>
    el("button", {
      class: "p-seg-btn",
      text,
      attrs: { type: "button", "data-testid": `gen-mode-${m}`, "aria-pressed": String(m === mode) },
      on: {
        click: () => {
          mode = m;
          setRange();
          void generate();
        },
      },
    });
  const pw = modeBtn("password", "Random");
  const pp = modeBtn("passphrase", "Passphrase");

  function setRange(): void {
    pw.setAttribute("aria-pressed", String(mode === "password"));
    pp.setAttribute("aria-pressed", String(mode === "passphrase"));
    if (mode === "password") {
      size.min = String(MIN_LENGTH);
      size.max = String(MAX_LENGTH);
      size.value = String(DEFAULT_LENGTH);
      size.setAttribute("aria-label", "Length");
    } else {
      size.min = String(MIN_WORDS);
      size.max = String(MAX_WORDS);
      size.value = String(DEFAULT_WORDS);
      size.setAttribute("aria-label", "Words");
    }
    label();
  }

  function label(): void {
    replace(sizeLabel, mode === "password" ? "Length " : "Words ", el("span", { class: "c-mono", text: size.value }));
    const pct = ((Number(size.value) - Number(size.min)) / (Number(size.max) - Number(size.min))) * 100;
    size.style.setProperty("--pct", `${pct}%`);
  }

  let seq = 0;
  async function generate(): Promise<void> {
    const mine = ++seq;
    const n = Number(size.value);
    const r =
      mode === "password"
        ? await request({ type: "generate.password", minLength: clampInt(n, MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH), maxLength: clampInt(n, MIN_LENGTH, MAX_LENGTH, DEFAULT_LENGTH) })
        : await request({ type: "generate.passphrase", words: clampInt(n, MIN_WORDS, MAX_WORDS, DEFAULT_WORDS) });
    if (mine !== seq) return;
    if (r.ok && isObj(r.result) && isStr(r.result["value"], 4096, 1)) {
      value = r.result["value"];
      replace(out, ...secretSpans(value));
      bits.textContent = bitsText(r.result["entropyBits"]);
    } else {
      value = "";
      replace(out);
      bits.textContent = "";
      status.error(r.ok ? "bad_reply" : r.error);
    }
  }

  size.addEventListener("input", () => {
    label();
    void generate();
  });

  const again = btn("Again", "gen-again", () => void generate(), "sec", "");
  const copy = btn("Copy", "gen-copy", () => {
    if (!value) return;
    void request({ type: "generated.copy", value }).then((r) => {
      if (r.ok) status.copied("Password", clearInMsOf(r.result));
      else status.say(errorText(r.error), true);
    });
  }, "sec", "");
  const fill = btn("Fill new password", "gen-fill", () => {
    if (!value) return;
    void request({ type: "generated.fill", value }).then((r) => {
      status.say(r.ok ? "Filled. Submit the form to save it." : errorText(r.error), !r.ok);
    });
  }, "pri", "");
  copy.classList.add("c-grow");
  fill.classList.add("c-grow");

  const backBtn = el("button", { class: "p-icon-btn", attrs: { type: "button", "aria-label": "Back", "data-testid": "gen-back" }, on: { click: back } }, icon(ICON.back, 16));
  const node = el(
    "section",
    { class: "p-gen", attrs: { "aria-label": "Generate", "data-testid": "generator" } },
    el("div", { class: "c-hstack p-gen-head" }, backBtn, el("h2", { class: "c-sub p-gen-t", text: "Generate" })),
    el("div", { class: "p-seg", attrs: { role: "group", "aria-label": "Generator mode" } }, pw, pp),
    out,
    el("div", { class: "p-gen-line" }, sizeLabel, bits),
    size,
    el("div", { class: "p-spacer" }),
    status.el,
    el("div", { class: "c-hstack" }, again, copy, fill),
  );
  setRange();
  void generate();
  return {
    node,
    focus: () => copy.focus(),
    dispose: () => status.dispose(),
  };
}
