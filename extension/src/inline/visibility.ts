// DC-7: the inline iframe and the save bar ignore clicks unless they have been fully visible
// (IntersectionObserver v2 `isVisible`, whole frame in view) without a break for at least 500 ms. A page
// that fades the iframe to opacity 0, covers it, transforms it or moves it partly out of view resets the
// clock. So does any change of where or how big the frame is (P4A-1): the content script reports moves
// of our host element (`moved`), the frame's own `resize` events count as moves, and an observer entry
// whose geometry differs from the last one restarts the clock too. The 500 ms are about one place on
// the screen, not about time since the frame first became visible. Pure: the frames feed it observer
// entries and ask it at click time. Without `isVisible` support it never becomes interactive (fail
// closed).

export const VISIBLE_MS = 500;
/** IntersectionObserver v2 minimum `delay` is 100 ms. */
export const OBSERVER_DELAY_MS = 100;

export class VisibilityGate {
  private since: number | null = null;
  private geometry: string | null = null;

  constructor(private readonly minMs: number = VISIBLE_MS) {}

  /**
   * One observer entry: `isVisible` (undefined when unsupported), `intersectionRatio`, and optionally a
   * geometry key (rects of the entry); a different key than last time counts as a move.
   */
  update(isVisible: boolean | undefined, ratio: number, now: number, geometry?: string): void {
    const moved = geometry !== undefined && this.geometry !== null && geometry !== this.geometry;
    if (geometry !== undefined) this.geometry = geometry;
    const visible = isVisible === true && ratio >= 0.99;
    if (!visible) this.since = null;
    else if (this.since === null || moved) this.since = now;
  }

  /** The frame moved or changed size while (maybe) staying visible: the 500 ms start again. */
  moved(now: number): void {
    if (this.since !== null) this.since = now;
  }

  /** Called when the document is hidden (tab switch): start over. */
  reset(): void {
    this.since = null;
  }

  interactive(now: number): boolean {
    return this.since !== null && now - this.since >= this.minMs;
  }
}

/** A geometry key for an observer entry (rounded to whole pixels). */
export function geometryKey(e: { boundingClientRect: DOMRectReadOnly; rootBounds: DOMRectReadOnly | null; intersectionRect: DOMRectReadOnly }): string {
  const r = (x: DOMRectReadOnly | null): string => (x ? `${Math.round(x.x)},${Math.round(x.y)},${Math.round(x.width)},${Math.round(x.height)}` : "-");
  return `${r(e.boundingClientRect)}|${r(e.rootBounds)}|${r(e.intersectionRect)}`;
}
