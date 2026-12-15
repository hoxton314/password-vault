// Which inputs exist and which are usable: shared by detection (detect.ts), the feature record
// (form-record.ts), rotation and save capture.

/** Rendered, not hidden by the usual means, at least a few pixels big. The fill re-checks more (fill-visibility.ts). */
export function isShown(e: HTMLElement): boolean {
  if (e.hidden || e.getClientRects().length === 0) return false;
  const r = e.getBoundingClientRect();
  if (r.width < 4 || r.height < 4) return false;
  const s = getComputedStyle(e);
  return s.visibility !== "hidden" && s.display !== "none" && Number(s.opacity) > 0;
}

/** A form control the classifier reads: an input, or (form-fill.md §11.1) a select or textarea. */
export type Control = HTMLInputElement | HTMLSelectElement | HTMLTextAreaElement;

/** Visible, enabled and editable. */
export function isUsable(i: Control): boolean {
  return !i.disabled && !(i instanceof HTMLSelectElement ? false : i.readOnly) && isShown(i);
}

/** Every input under `root`, including inside open shadow roots, in tree order; open shadow roots go to `shadows`. */
export function deepInputs(root: Document | ShadowRoot, shadows?: ShadowRoot[]): HTMLInputElement[] {
  return deepControls(root, shadows).filter((e): e is HTMLInputElement => e instanceof HTMLInputElement);
}

/** Every input, select and textarea under `root` (open shadow roots included), in tree order. */
export function deepControls(root: Document | ShadowRoot, shadows?: ShadowRoot[]): Control[] {
  const out: Control[] = [];
  const walk = (r: Document | ShadowRoot): void => {
    const doc = r instanceof Document ? r : r.ownerDocument;
    const w = doc.createTreeWalker(r, NodeFilter.SHOW_ELEMENT);
    for (let n = w.nextNode(); n !== null; n = w.nextNode()) {
      const e = n as Element;
      if (e instanceof HTMLInputElement || e instanceof HTMLSelectElement || e instanceof HTMLTextAreaElement) out.push(e);
      const sr = e.shadowRoot; // null for closed roots, including our own UI
      if (sr) {
        shadows?.push(sr);
        walk(sr);
      }
    }
  };
  walk(root);
  return out;
}
