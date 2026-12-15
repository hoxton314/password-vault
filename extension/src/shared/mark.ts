// The Password Vault key mark (System C v2, "C v2 · Mark") for UI built with DOM calls: the content
// script's shadow DOM can't load `c2/mark.svg` from the page, and an inline <svg> can take the text
// colour or an outline (the popup's locked state). Extension pages that only need the solid mark can
// use the `.c-mark` class from static/c2/base.css instead.
//
// Single source: design/mark/key-master.svg and key-small.svg. build.mjs fails if these strings no
// longer match the path in those files, so edit the SVGs and copy the `d` here, never the reverse.

/** Master cut, for 24 px and up. */
export const MARK_MASTER_D =
  "M12.43 5.0A11.47 11.47 0 0 1 28.65 5.0L35.12 11.47A2.79 2.79 0 0 1 35.12 15.41L32.76 17.78A1.67 1.67 0 0 0 32.76 20.14L58.64 46.03A1.34 1.34 0 0 1 59.0 47.28L56.99 55.99A1.34 1.34 0 0 1 55.99 56.99L47.28 59.0A1.34 1.34 0 0 1 46.03 58.64L43.71 56.32A0.89 0.89 0 0 1 43.46 55.58L44.43 48.1A0.89 0.89 0 0 0 43.43 47.1L35.95 48.07A0.89 0.89 0 0 1 35.21 47.82L34.22 46.83A0.89 0.89 0 0 1 33.96 46.16L34.29 39.26A0.89 0.89 0 0 0 33.35 38.32L26.45 38.65A0.89 0.89 0 0 1 25.78 38.39L20.14 32.76A1.67 1.67 0 0 0 17.78 32.76L15.41 35.12A2.79 2.79 0 0 1 11.47 35.12L5.0 28.65A11.47 11.47 0 0 1 5.0 12.43ZM21.33 21.33A6.13 6.13 0 1 0 12.65 12.65A6.13 6.13 0 1 0 21.33 21.33Z";

/** Small cut, for 22 px and below (bigger hole, deeper cuts). */
export const MARK_SMALL_D =
  "M12.64 1.0A13.02 13.02 0 0 1 31.05 1.0L38.28 8.23A3.32 3.32 0 0 1 38.28 12.93L35.46 15.74A1.99 1.99 0 0 0 35.46 18.56L62.56 45.66A1.59 1.59 0 0 1 63.0 47.1L60.56 59.31A1.59 1.59 0 0 1 59.31 60.56L47.1 63.0A1.59 1.59 0 0 1 45.66 62.56L44.31 61.21A1.06 1.06 0 0 1 44.02 60.27L45.98 49.66A1.06 1.06 0 0 0 44.74 48.42L34.14 50.39A1.06 1.06 0 0 1 33.19 50.09L31.63 48.53A1.06 1.06 0 0 1 31.33 47.6L32.87 38.34A1.06 1.06 0 0 0 31.65 37.12L22.39 38.66A1.06 1.06 0 0 1 21.46 38.36L18.56 35.46A1.99 1.99 0 0 0 15.74 35.46L12.93 38.28A3.32 3.32 0 0 1 8.23 38.28L1.0 31.05A13.02 13.02 0 0 1 1.0 12.64ZM22.32 22.32A7.97 7.97 0 1 0 11.05 11.05A7.97 7.97 0 1 0 22.32 22.32Z";

export interface MarkOptions {
  /** Rendered size in px (square). The small cut is picked at 22 px and below. */
  readonly size: number;
  /** Outline only (the board's locked state: no fill, 5-unit stroke in currentColor). */
  readonly outline?: boolean;
}

/** The mark as an <svg> element in currentColor, built with DOM calls (no markup strings, TM-R27). */
export function markSvg(opts: MarkOptions): SVGSVGElement {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  const size = String(opts.size);
  s.setAttribute("viewBox", "0 0 64 64");
  s.setAttribute("width", size);
  s.setAttribute("height", size);
  s.setAttribute("aria-hidden", "true");
  const p = document.createElementNS(ns, "path");
  p.setAttribute("fill-rule", "evenodd");
  p.setAttribute("d", opts.size <= 22 ? MARK_SMALL_D : MARK_MASTER_D);
  if (opts.outline) {
    p.setAttribute("fill", "none");
    p.setAttribute("stroke", "currentColor");
    p.setAttribute("stroke-width", "5");
  } else {
    p.setAttribute("fill", "currentColor");
  }
  s.append(p);
  return s;
}
