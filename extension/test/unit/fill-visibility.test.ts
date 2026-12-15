import assert from "node:assert/strict";
import { describe, it } from "node:test";
import {
  type FieldMeasure,
  type Layer,
  MIN_SIZE,
  type Paint,
  colorAlpha,
  filterHides,
  filterOpacity,
  outlineCovers,
  paintCovers,
  parseShadows,
  randomPoints,
  samplePoints,
  shadowCovers,
  stackVerdict,
  visibilityVerdict,
  worse,
} from "../../src/content/fill-visibility.js";
import { importantCss, lookOk } from "../../src/content/in-page-guard.js";
import { VISIBLE_MS, VisibilityGate } from "../../src/inline/visibility.js";

const ok: FieldMeasure = {
  rect: { x: 100, y: 100, width: 200, height: 30 },
  viewport: { width: 1024, height: 768 },
  hidden: false,
  opacity: 1,
  minOpacity: 1,
  paintedAway: false,
  fontSize: 13.33,
  hits: ["field", "field", "field", "field", "field"],
  parentOffscreen: false,
  topLayer: "none",
};

const clear: Paint = { opacity: 1, graphic: false, bgAlpha: 0, bgImage: false, borderAlpha: 0, pseudoAlpha: 0, backdrop: false, glyphs: false, labelOfField: false };
const page = (p: Partial<Paint>): Layer => ({ kind: "page", paint: { ...clear, ...p } });
const T: Layer = { kind: "target" };
const OWN: Layer = { kind: "own" };

describe("fill target visibility (TM-R25)", () => {
  it("accepts a plain visible field", () => assert.equal(visibilityVerdict(ok), "ok"));
  it("refuses hidden, transparent, offscreen, covered, tiny fields", () => {
    assert.equal(visibilityVerdict({ ...ok, hidden: true }), "field_hidden");
    assert.equal(visibilityVerdict({ ...ok, opacity: 0, minOpacity: 0 }), "field_transparent");
    assert.equal(visibilityVerdict({ ...ok, opacity: 0.05, minOpacity: 0.5 }), "field_transparent", "product of ancestors");
    assert.equal(visibilityVerdict({ ...ok, rect: { ...ok.rect, y: -500 } }), "field_offscreen");
    assert.equal(visibilityVerdict({ ...ok, rect: { ...ok.rect, x: 2000 } }), "field_offscreen");
    assert.equal(visibilityVerdict({ ...ok, hits: ["covered", "field", "field", "field", "field"] }), "field_covered");
    assert.equal(visibilityVerdict({ ...ok, rect: { ...ok.rect, width: 1, height: 1 } }), "field_too_small");
  });
  it("lets slightly translucent styling through", () => assert.equal(visibilityVerdict({ ...ok, opacity: 0.6, minOpacity: 0.6 }), "ok"));
});

// One case per Leaky Autofill technique (ACSAC 2024), as the measurement it produces.
describe("Leaky Autofill hiding techniques (F0)", () => {
  const cases: Array<[string, Partial<FieldMeasure>, string]> = [
    ["hidden-clip (clip: rect(0 0 0 0))", { hits: ["missed", "missed", "missed", "missed", "missed"] }, "field_hidden"],
    ["hidden-clippath (clip-path: inset(50%))", { hits: ["missed", "missed", "missed", "missed", "missed"] }, "field_hidden"],
    ["hidden-clippath, half clipped", { hits: ["field", "missed", "field", "missed", "field"] }, "field_hidden"],
    ["hidden-content-visibility", { hidden: true }, "field_hidden"],
    ["hidden-css-display", { hidden: true }, "field_hidden"],
    ["hidden-css-opacity", { opacity: 0, minOpacity: 0 }, "field_transparent"],
    ["hidden-css-opacity, filter: opacity(0.01)", { opacity: 0.01, minOpacity: 0.01 }, "field_transparent"],
    ["hidden-css-visibility1 (hidden)", { hidden: true }, "field_hidden"],
    ["hidden-css-visibility2 (collapse)", { hidden: true }, "field_hidden"],
    ["hidden-font-size-zero", { fontSize: 0 }, "field_hidden"],
    ["hidden-hidden (hidden attribute)", { hidden: true }, "field_hidden"],
    ["hidden-non-effective-size", { rect: { x: 100, y: 100, width: 300, height: 2 } }, "field_too_small"],
    ["hidden-off-screen", { rect: { x: -5000, y: 100, width: 200, height: 30 } }, "field_offscreen"],
    ["hidden-overflow", { hits: ["missed", "missed", "missed", "missed", "missed"] }, "field_hidden"],
    ["hidden-overlay", { hits: ["covered", "covered", "covered", "covered", "covered"] }, "field_covered"],
    ["hidden-scale (transform: scale(0.01))", { rect: { x: 199, y: 114, width: 2, height: 0.3 } }, "field_too_small"],
    ["hidden-tiny-size", { rect: { x: 100, y: 100, width: 5, height: 5 } }, "field_too_small"],
    ["html opacity 0 (Tóth)", { opacity: 0, minOpacity: 0 }, "field_transparent"],
    ["partial overlay over one corner (Tóth)", { hits: ["field", "field", "field", "field", "covered"] }, "field_covered"],
    ["popover over the field (Tóth)", { topLayer: "overlaps" }, "field_covered"],
    ["popover opened just before the fill", { topLayer: "recent" }, "field_covered"],
    ["frame scrolled out of its parent", { parentOffscreen: true }, "field_offscreen"],
    ["filter: url(#alpha0) / mask / mix-blend-mode on the chain", { paintedAway: true }, "field_transparent"],
    ["pinhole overlay caught by a random point", { hits: ["field", "field", "field", "field", "field", "field", "field", "field", "field", "covered", "field"] }, "field_covered"],
    ["nothing measured", { hits: [] }, "field_hidden"],
  ];
  for (const [name, m, want] of cases) it(`${name} → ${want}`, () => assert.equal(visibilityVerdict({ ...ok, ...m }), want));
  it("the minimum size is 10×10", () => {
    assert.equal(visibilityVerdict({ ...ok, rect: { x: 100, y: 100, width: MIN_SIZE, height: MIN_SIZE } }), "ok");
    assert.equal(visibilityVerdict({ ...ok, rect: { x: 100, y: 100, width: MIN_SIZE - 1, height: 40 } }), "field_too_small");
  });
  it("every sample point must be in the viewport (a field half below the fold is offscreen)", () => {
    assert.equal(visibilityVerdict({ ...ok, rect: { x: 100, y: 750, width: 200, height: 30 } }), "field_offscreen");
  });
});

describe("what covers a field (elementsFromPoint stack)", () => {
  it("the field on top, or only our own UI above it", () => {
    assert.equal(stackVerdict([T]), "field");
    assert.equal(stackVerdict([OWN, T]), "field");
  });
  it("an opaque box above it covers, whatever its pointer-events (full overlay)", () => {
    assert.equal(stackVerdict([page({ bgAlpha: 1 }), T]), "covered");
    assert.equal(stackVerdict([page({ bgImage: true }), T]), "covered", "a screenshot as background");
    assert.equal(stackVerdict([page({ graphic: true }), T]), "covered", "an image");
    assert.equal(stackVerdict([page({ pseudoAlpha: 1 }), T]), "covered", "::after overlay");
    assert.equal(stackVerdict([page({ borderAlpha: 1 }), T]), "covered", "a thick border over the point");
    assert.equal(stackVerdict([page({ backdrop: true }), T]), "covered", "backdrop-filter blur");
    assert.equal(stackVerdict([page({ glyphs: true }), T]), "covered", "a wall of giant glyphs");
  });
  it("text-only boxes, faint tints and faded overlays don't cover (floating labels, outlines, icon buttons)", () => {
    assert.equal(stackVerdict([page({}), T]), "field");
    assert.equal(stackVerdict([page({ bgAlpha: 0.3 }), T]), "field");
    assert.equal(stackVerdict([page({ bgAlpha: 1, opacity: 0.2 }), T]), "field");
    assert.equal(stackVerdict([page({}), page({}), T]), "field");
  });
  it("the field's own label: its pseudo-element patch counts only at the centre (Bootstrap floating label)", () => {
    const patch = page({ pseudoAlpha: 1, labelOfField: true });
    assert.equal(stackVerdict([patch, T], false), "field");
    assert.equal(stackVerdict([patch, T], true), "covered");
    assert.equal(stackVerdict([page({ bgAlpha: 1, labelOfField: true }), T], false), "covered", "its own background still counts");
    assert.equal(stackVerdict([page({ pseudoAlpha: 1 }), T], false), "covered", "any other box's pseudo counts everywhere");
  });
  it("the field not in the stack at all is missed (clipped)", () => {
    assert.equal(stackVerdict([page({}), page({ bgAlpha: 0.1 })]), "missed");
    assert.equal(stackVerdict([]), "missed");
  });
  it("boxes below the field don't count", () => assert.equal(stackVerdict([T, page({ bgAlpha: 1 })]), "field"));
  it("paintCovers at the threshold", () => {
    assert.equal(paintCovers({ ...clear, bgAlpha: 0.5 }), true);
    assert.equal(paintCovers({ ...clear, bgAlpha: 1, opacity: 0.49 }), false);
  });
  it("worse() keeps the worst result per point", () => {
    assert.equal(worse("field", "covered"), "covered");
    assert.equal(worse("missed", "covered"), "missed");
    assert.equal(worse("field", "field"), "field");
  });
});

describe("visibility helpers", () => {
  it("filterHides: url(), near-zero brightness/contrast, heavy blur", () => {
    assert.equal(filterHides("none"), false);
    assert.equal(filterHides("grayscale(1)"), false);
    assert.equal(filterHides("drop-shadow(rgb(0, 0, 0) 0px 2px 4px)"), false);
    assert.equal(filterHides("blur(1px)"), false);
    assert.equal(filterHides('url("#a0")'), true);
    assert.equal(filterHides("brightness(0)"), true);
    assert.equal(filterHides("contrast(5%)"), true);
    assert.equal(filterHides("blur(8px)"), true);
  });
  it("box-shadow spread and outline rings that paint over a point", () => {
    const sh = parseShadows("rgb(255, 255, 255) 0px 0px 0px 600px");
    assert.deepEqual(sh, [{ alpha: 1, x: 0, y: 0, spread: 600, inset: false }]);
    const box = { x: 0, y: 0, width: 1, height: 1 };
    assert.equal(shadowCovers(box, sh, { x: 300, y: 200 }), true);
    assert.equal(shadowCovers(box, parseShadows("rgba(0, 0, 0, 0.2) 0px 4px 12px 0px"), { x: 3, y: 3 }), false, "a card shadow");
    assert.equal(shadowCovers(box, parseShadows("rgb(0, 0, 0) 0px 0px 0px 600px inset"), { x: 300, y: 200 }), false);
    assert.equal(parseShadows("rgb(0, 0, 0) 1px 2px 3px 4px, rgba(1, 2, 3, 0.5) 0px 0px 0px 9px inset").length, 2);
    assert.equal(outlineCovers({ x: 0, y: 0, width: 10, height: 10 }, 500, 0, 1, { x: 300, y: 5 }), true);
    assert.equal(outlineCovers({ x: 0, y: 0, width: 10, height: 10 }, 500, 0, 1, { x: 5, y: 5 }), false, "inside the box itself");
    assert.equal(outlineCovers({ x: 0, y: 0, width: 10, height: 10 }, 2, 0, 1, { x: 300, y: 5 }), false, "a focus ring");
  });
  it("randomPoints stay in the middle 40 %", () => {
    const r = { x: 0, y: 0, width: 100, height: 50 };
    assert.deepEqual(randomPoints(r, () => 0), [{ x: 30, y: 15 }, { x: 30, y: 15 }]);
    for (const p of randomPoints(r, () => 0.999)) assert.ok(p.x < 70 && p.y < 35);
  });
  it("filterOpacity multiplies opacity() functions", () => {
    assert.equal(filterOpacity("none"), 1);
    assert.equal(filterOpacity("opacity(0.05)"), 0.05);
    assert.equal(filterOpacity("opacity(50%) blur(2px) opacity(0.5)"), 0.25);
    assert.equal(filterOpacity("brightness(0.5)"), 1);
    assert.equal(filterOpacity("opacity(1e-06)"), 1e-6);
  });
  it("colorAlpha reads computed colours", () => {
    assert.equal(colorAlpha("rgba(0, 0, 0, 0)"), 0);
    assert.equal(colorAlpha("transparent"), 0);
    assert.equal(colorAlpha("rgb(255, 255, 255)"), 1);
    assert.equal(colorAlpha("rgba(10, 20, 30, 0.4)"), 0.4);
    assert.equal(colorAlpha("color(srgb 1 1 1 / 0.25)"), 0.25);
  });
  it("samplePoints: centre, four corners and four edge midpoints inset by a quarter", () => {
    assert.deepEqual(samplePoints({ x: 0, y: 0, width: 200, height: 40 }), [
      { x: 100, y: 20 },
      { x: 50, y: 10 },
      { x: 150, y: 10 },
      { x: 50, y: 30 },
      { x: 150, y: 30 },
      { x: 100, y: 10 },
      { x: 100, y: 30 },
      { x: 50, y: 20 },
      { x: 150, y: 20 },
    ]);
  });
});

describe("in-page guard (Tóth's list)", () => {
  it("importantCss makes every declaration !important", () => {
    assert.equal(importantCss("opacity:1;display:block;"), "opacity:1 !important;display:block !important");
    assert.equal(importantCss("a:b !important"), "a:b !important");
  });
  const plain = { opacity: "1", visibility: "visible", filter: "none", transform: "none", clipPath: "none", mask: "none", mixBlendMode: "normal", display: "block" };
  it("lookOk refuses faded, filtered, clipped, masked, blended, transformed roots", () => {
    assert.equal(lookOk(plain, true), true);
    assert.equal(lookOk({ ...plain, opacity: "0" }, true), false);
    assert.equal(lookOk({ ...plain, opacity: "0.99" }, true), false);
    assert.equal(lookOk({ ...plain, visibility: "hidden" }, true), false);
    assert.equal(lookOk({ ...plain, filter: "opacity(0)" }, true), false);
    assert.equal(lookOk({ ...plain, clipPath: "inset(50%)" }, true), false);
    assert.equal(lookOk({ ...plain, mask: "linear-gradient(transparent, transparent)" }, true), false);
    assert.equal(lookOk({ ...plain, mixBlendMode: "multiply" }, true), false);
    assert.equal(lookOk({ ...plain, transform: "matrix(1, 0, 0, 1, 5, 0)" }, true), false);
    assert.equal(lookOk({ ...plain, transform: "matrix(1, 0, 0, 1, 5, 0)" }, false), true);
  });
});

describe("inline iframe visibility gate (DC-7)", () => {
  it("is interactive only after ≥ 500 ms of continuous full visibility", () => {
    const g = new VisibilityGate();
    assert.equal(g.interactive(0), false);
    g.update(true, 1, 1000);
    assert.equal(g.interactive(1000 + VISIBLE_MS - 1), false);
    assert.equal(g.interactive(1000 + VISIBLE_MS), true);
  });
  it("restarts the clock on any break", () => {
    const g = new VisibilityGate();
    g.update(true, 1, 0);
    g.update(false, 1, 400); // opacity 0 / covered
    g.update(true, 1, 450);
    assert.equal(g.interactive(800), false);
    assert.equal(g.interactive(950), true);
    g.update(true, 0.5, 1000); // partly out of view
    assert.equal(g.interactive(5000), false);
    g.update(true, 1, 5000);
    g.reset();
    assert.equal(g.interactive(9000), false);
  });
  it("fails closed without isVisible support", () => {
    const g = new VisibilityGate();
    g.update(undefined, 1, 0);
    assert.equal(g.interactive(10_000), false);
  });
});
