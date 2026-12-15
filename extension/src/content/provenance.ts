// Where a field's current value came from (P4A-2). A save capture uses a password only if the user typed
// it (a trusted `input` event left that exact value), or we put it there (a vault fill or the
// generator). A value the page set by script (`input.value = guess`, a synthetic `input` event) counts
// as empty, so a page can't feed its own guesses to the core's password comparison and read the answer
// off the save bar.
//
// Also trusted user activity, for the inline icon (P4A-3: it appears only after the user did something,
// never on a scripted focus).

const trusted = new WeakMap<HTMLInputElement, string>();
const filled = new WeakMap<HTMLInputElement, string>();
/** F3: the same for selects and textareas (identity save capture, form-fill.md §11.7). */
type Other = HTMLSelectElement | HTMLTextAreaElement;
const trustedOther = new WeakMap<Other, string>();
const filledOther = new WeakMap<Other, string>();
let lastActivity = -Infinity;

/** A window for "the focus came from the user" after a trusted pointerdown/keydown. */
export const ACTIVITY_MS = 1_000;

/** Call once per frame: records values left by trusted input events and trusted user activity. */
export function trackProvenance(): void {
  window.addEventListener(
    "input",
    (e) => {
      const t = e.composedPath()[0];
      if (e.isTrusted && t instanceof HTMLInputElement) trusted.set(t, t.value);
      else if (e.isTrusted && (t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement)) trustedOther.set(t, t.value);
    },
    true,
  );
  // A select changed by the user fires a trusted `change` (and `input`); keyboard or mouse alike.
  window.addEventListener(
    "change",
    (e) => {
      const t = e.composedPath()[0];
      if (e.isTrusted && (t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement)) trustedOther.set(t, t.value);
    },
    true,
  );
  const activity = (e: Event): void => {
    if (e.isTrusted) lastActivity = performance.now();
  };
  window.addEventListener("pointerdown", activity, true);
  window.addEventListener("keydown", activity, true);
}

/** Our own fill from the vault (also trusted; unchanged at submit = already saved, no prompt). */
export function markFilled(input: HTMLInputElement, value: string): void {
  trusted.set(input, value);
  filled.set(input, value);
}

/** A generated password we put in: trusted, and new (it prompts). */
export function markGenerated(input: HTMLInputElement, value: string): void {
  trusted.set(input, value);
  filled.delete(input);
}

/** The field's value came from the user or from us, and hasn't been changed by script since. */
export function isTrustedValue(input: HTMLInputElement): boolean {
  return input.value !== "" && trusted.get(input) === input.value;
}

/** The value is a vault fill of ours, unchanged. */
export function isFilledUnchanged(input: HTMLInputElement): boolean {
  return input.value !== "" && filled.get(input) === input.value;
}

/** F3: any control we filled from the vault (inputs, selects, textareas). */
export function markFilledControl(c: HTMLInputElement | Other): void {
  if (c instanceof HTMLInputElement) markFilled(c, c.value);
  else {
    trustedOther.set(c, c.value);
    filledOther.set(c, c.value);
  }
}

/** F3: the control's value came from the user or from us and is not empty. */
export function isTrustedControl(c: HTMLInputElement | Other): boolean {
  if (c instanceof HTMLInputElement) return isTrustedValue(c);
  return c.value !== "" && trustedOther.get(c) === c.value;
}

/** F3: an unchanged vault fill of ours. */
export function isFilledUnchangedControl(c: HTMLInputElement | Other): boolean {
  if (c instanceof HTMLInputElement) return isFilledUnchanged(c);
  return c.value !== "" && filledOther.get(c) === c.value;
}

/** The user pressed a key or a pointer within the last second (or `ms`). */
export function recentActivity(ms: number = ACTIVITY_MS): boolean {
  return performance.now() - lastActivity < ms;
}
