// Board 14 E-InPage / T-E-InPage: the C v2 values the content script repeats for what it draws straight
// in the page (the field icon, the iframes' frames; src/content/in-page-style.ts) must stay those of the
// single sources, design/themes.json (both themes), design/tokens.css and static/c2/base.css.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import { IN_PAGE_E1, IN_PAGE_FOCUS, IN_PAGE_RADII, IN_PAGE_THEMES, currentInPageTheme, frameBoxCss, inPageTokens, onInPageThemeChange, setInPageTheme } from "../../src/content/in-page-style.js";
import { THEMES } from "../../src/shared/theme.js";

const themes = JSON.parse(readFileSync("../design/themes.json", "utf8")) as { themes: Record<string, Record<string, string>> };

describe("in-page style (board 14 E-InPage, T-E-InPage)", () => {
  it("repeats design/themes.json values exactly, for every theme", () => {
    assert.deepEqual(Object.keys(IN_PAGE_THEMES).sort(), Object.keys(themes.themes).sort());
    for (const t of THEMES) {
      for (const [name, value] of Object.entries(IN_PAGE_THEMES[t])) {
        const want = themes.themes[t]![name.replaceAll("-", "_")];
        assert.ok(want, `${name} missing from themes.json ${t}`);
        assert.equal(value.toLowerCase(), want.toLowerCase(), `${t} ${name}`);
      }
    }
  });

  it("graphite equals design/tokens.css, and the graphite and signal radii too", () => {
    const tokens = readFileSync("../design/tokens.css", "utf8");
    assert.deepEqual(IN_PAGE_RADII.signal, IN_PAGE_RADII.graphite, "signal keeps graphite's corners");
    for (const [name, value] of Object.entries({ ...IN_PAGE_THEMES.graphite, ...IN_PAGE_RADII.graphite })) {
      const m = tokens.match(new RegExp(`--${name}:\\s*([^;]+);`));
      assert.ok(m, `--${name} missing from design/tokens.css`);
      assert.equal(value.toLowerCase(), m[1]!.trim().toLowerCase(), `--${name}`);
    }
  });

  it("Kreatura is square with the 3 px dashed ring (the Kreatura look, rules 2 and 3); the others keep 2 px solid", () => {
    assert.deepEqual(Object.keys(IN_PAGE_RADII).sort(), [...THEMES].sort());
    assert.deepEqual(Object.keys(IN_PAGE_FOCUS).sort(), [...THEMES].sort());
    assert.deepEqual(IN_PAGE_RADII.kreatura, { "r-sm": "0px", "r-md": "0px" });
    assert.deepEqual(IN_PAGE_FOCUS.kreatura, { "ring-w": "3px", "ring-style": "dashed", "ring-off": "3px" });
    for (const t of ["graphite", "signal"] as const) assert.deepEqual(IN_PAGE_FOCUS[t], { "ring-w": "2px", "ring-style": "solid", "ring-off": "1px" });
    // The same variables as the extension pages (static/c2/base.css), so the page and the frames agree.
    const base = readFileSync("static/c2/base.css", "utf8");
    const k = base.match(/:root\[data-theme="kreatura"\] \{([^}]*)\}/)?.[1] ?? "";
    assert.match(k, /--r-sm: 0px;/);
    assert.match(k, /--r-md: 0px;/);
    assert.match(k, /--ring-w: 3px; --ring-style: dashed; --ring-off: 3px;/);
  });

  it("uses base.css's e1 elevation", () => {
    const base = readFileSync("static/c2/base.css", "utf8");
    assert.equal(IN_PAGE_E1, base.match(/--e1:\s*([^;]+);/)?.[1]?.trim());
  });

  it("frames an iframe with border_strong, r_md, raised and e1 of the theme the worker said", () => {
    assert.equal(currentInPageTheme(), "graphite", "graphite until the worker says otherwise");
    let css = frameBoxCss();
    assert.match(css, /border:1px solid #434A57;/);
    assert.match(css, /border-radius:6px;/);
    assert.match(css, /background:#1C2029;/);
    assert.ok(css.includes(`box-shadow:${IN_PAGE_E1};`));
    setInPageTheme("signal");
    css = frameBoxCss();
    assert.match(css, /border:1px solid #7B88EC;/);
    assert.match(css, /background:#2833A3;/);
    assert.match(css, /border-radius:6px;/);
    assert.equal(inPageTokens().accent, "#FF6A00");
    assert.equal(inPageTokens()["ring-style"], "solid");
    setInPageTheme("kreatura");
    css = frameBoxCss();
    assert.match(css, /border:1px solid #86788E;/);
    assert.match(css, /background:#332A3C;/);
    assert.match(css, /border-radius:0px;/);
    assert.equal(inPageTokens().accent, "#E2CFA0");
    assert.equal(inPageTokens()["r-sm"], "0px");
    assert.equal(inPageTokens()["ring-style"], "dashed");
    setInPageTheme("graphite");
  });

  it("tells the field icon about a change (the save bar's answer re-themes it too), once per change", () => {
    let n = 0;
    onInPageThemeChange(() => n++);
    setInPageTheme("signal");
    setInPageTheme("signal");
    assert.equal(n, 1);
    setInPageTheme("graphite");
    assert.equal(n, 2);
  });
});
