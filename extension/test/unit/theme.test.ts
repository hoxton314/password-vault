// The account's UI theme in the extension (data-model §2.9; design/themes.json): the cached-value parse
// (equal to pvault-wasm's themeFromCache), the generated token CSS, both themes' contrast, every colour
// a stylesheet uses defined in both themes, the paired kinds and the popup's Settings row.

import assert from "node:assert/strict";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { describe, it } from "node:test";
import { pairedVault } from "../../src/background/paired-vault.js";
import { parseOffer } from "../../src/content/fill-offer.js";
import { parsePageRequest } from "../../src/shared/messages.js";
import { setThemeChanged, statusTheme } from "../../src/shared/nm-protocol.js";
import { THEMES, type ThemeId, chooseTheme, followTheme, parseTheme } from "../../src/shared/theme.js";

interface ThemesJson {
  default: string;
  themes: Record<string, Record<string, string>>;
}
const json = JSON.parse(readFileSync("../design/themes.json", "utf8")) as ThemesJson;

/** Every value a cache or a daemon could hand us; only the exact three ids are themes. */
export const PARSE_VECTORS: ReadonlyArray<readonly [unknown, string]> = [
  ["graphite", "graphite"],
  ["signal", "signal"],
  ["kreatura", "kreatura"],
  ["Kreatura", "graphite"],
  ["KREATURA", "graphite"],
  ["kreatura ", "graphite"],
  ["kreatura\n", "graphite"],
  [["kreatura"], "graphite"],
  [undefined, "graphite"],
  [null, "graphite"],
  ["", "graphite"],
  ["Signal", "graphite"],
  ["SIGNAL", "graphite"],
  [" signal", "graphite"],
  ["signal ", "graphite"],
  ["signal\u0000", "graphite"],
  ["sígnal", "graphite"],
  ["dark", "graphite"],
  ["graphite;signal", "graphite"],
  [1, "graphite"],
  [true, "graphite"],
  [{}, "graphite"],
  [["signal"], "graphite"],
];

// ---- colours ----------------------------------------------------------------------------------

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
}
export function contrast(a: string, b: string): number {
  const [x, y] = [lum(a), lum(b)];
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}

/** Text on its surfaces: ≥ 4.5:1 in both themes (WCAG AA body text). */
const TEXT_PAIRS: ReadonlyArray<readonly [string, string]> = [
  ...["text", "text_muted", "text_subtle", "accent_hover", "link_hover", "attention", "danger", "safe", "secret_digit", "secret_symbol"].flatMap((f) =>
    ["bg", "surface", "raised", "sunken"].map((b) => [f, b] as const),
  ),
  ["text", "attention_bg"],
  ["text", "danger_bg"],
  ["text", "safe_bg"],
  ["attention", "attention_bg"],
  ["danger", "danger_bg"],
  ["safe", "safe_bg"],
  ["text", "touch_panel"],
  ["accent_hover", "touch_panel"],
  ["on_accent", "accent"],
  ["on_accent", "accent_hover"],
  ["on_accent", "accent_pressed"],
  ["on_danger", "danger"],
  ["on_danger", "danger_hover"],
  ["on_selection", "selection"],
  ["on_selection", "selection_busy"],
  ["on_selection_muted", "selection"],
  ["on_selection_muted", "selection_busy"],
  ["selection_icon", "selection"],
  ["selection_icon", "selection_busy"],
  ["on_highlight", "highlight"],
];

/** Non-text (focus rings, the primary button, shapes): ≥ 3:1. */
const UI_PAIRS: ReadonlyArray<readonly [string, string]> = ["bg", "surface", "raised"].map((b) => ["accent", b] as const);

describe("account theme: the cached value (data-model §2.9)", () => {
  it("parseTheme accepts exactly the three ids, anything else is graphite", () => {
    for (const [v, want] of PARSE_VECTORS) assert.equal(parseTheme(v), want, JSON.stringify(v));
    assert.deepEqual([...THEMES].sort(), Object.keys(json.themes).sort());
    assert.equal(json.default, "graphite");
  });

  it("followTheme: a reply without a theme keeps the known one; a value still switches (owner report 2026-11-19)", () => {
    // The unlock sequence with Signal cached: the vault before its first sync, an older desktop app.
    let t: ThemeId = "signal";
    for (const v of [undefined, null, undefined]) {
      t = followTheme(t, v);
      assert.equal(t, "signal", String(v));
    }
    assert.equal(followTheme("signal", "graphite"), "graphite");
    assert.equal(followTheme("graphite", "signal"), "signal");
    assert.equal(followTheme("signal", "Signal"), "graphite", "an unknown value is a value");
    assert.equal(followTheme("signal", 3), "graphite");
    assert.equal(followTheme("kreatura", undefined), "kreatura");
    assert.equal(followTheme("signal", "kreatura"), "kreatura");
  });

  it("is the same function as the WASM's themeFromCache (when the WASM is built)", async (t) => {
    const dir = resolve("dist/dev/wasm");
    if (!existsSync(join(dir, "pvault_wasm.js"))) {
      t.skip("no dist/dev/wasm (run ./build.sh dev)");
      return;
    }
    const m = (await import(pathToFileURL(join(dir, "pvault_wasm.js")).href)) as {
      initSync(o: { module: Uint8Array }): unknown;
      themeFromCache?: (v?: string) => string;
    };
    m.initSync({ module: readFileSync(join(dir, "pvault_wasm_bg.wasm")) });
    assert.equal(typeof m.themeFromCache, "function", "the WASM exports themeFromCache");
    for (const [v, want] of PARSE_VECTORS) {
      if (typeof v !== "string" && v !== undefined) continue;
      assert.equal(m.themeFromCache!(v), want, JSON.stringify(v));
      assert.equal(parseTheme(v), m.themeFromCache!(v), JSON.stringify(v));
    }
  });

  it("theme.set takes only a theme id; the content script reads the worker's theme the same way", () => {
    assert.deepEqual(parsePageRequest({ type: "theme.set", theme: "signal" }), { type: "theme.set", theme: "signal" });
    assert.equal(parsePageRequest({ type: "theme.set", theme: "Signal" }), null);
    assert.deepEqual(parsePageRequest({ type: "theme.set", theme: "kreatura" }), { type: "theme.set", theme: "kreatura" });
    assert.equal(parsePageRequest({ type: "theme.set", theme: "Kreatura" }), null);
    assert.equal(parsePageRequest({ type: "theme.set", theme: "signal", extra: 1 }), null);
    assert.equal(parsePageRequest({ type: "theme.set" }), null);
    const o = (theme: unknown) => parseOffer({ state: "locked", inline: 0, otp: false, theme })?.theme;
    assert.equal(o("signal"), "signal");
    assert.equal(o("graphite"), "graphite");
    assert.equal(o("SIGNAL"), "graphite");
    assert.equal(o("kreatura"), "kreatura");
    assert.equal(o(undefined), "graphite");
  });
});

describe("account theme: tokens (design/themes.json)", () => {
  it("static/c2/themes.css is generated from themes.json and is current", async () => {
    const gen = (await import(pathToFileURL(resolve("../web/shared/gen-themes-css.mjs")).href)) as { themesCss(j: unknown): string };
    assert.equal(readFileSync("static/c2/themes.css", "utf8"), gen.themesCss(json), "run node web/shared/gen-themes-css.mjs");
    const css = readFileSync("static/c2/themes.css", "utf8");
    for (const [id, tokens] of Object.entries(json.themes)) {
      const block = css.match(id === json.default ? /^:root \{([^}]*)\}/m : new RegExp(`^:root\\[data-theme="${id}"\\] \\{([^}]*)\\}`, "m"))?.[1];
      assert.ok(block, `${id} block`);
      for (const [name, value] of Object.entries(tokens)) {
        if (name === "label") continue;
        assert.ok(block.includes(`--${name.replaceAll("_", "-")}: ${value};`), `${id} --${name}`);
      }
    }
  });

  it("graphite equals design/tokens.css wherever both name a colour (graphite looks as before)", () => {
    const tokens = readFileSync("../design/tokens.css", "utf8");
    let n = 0;
    for (const m of tokens.matchAll(/--([a-z-]+):\s*(#[0-9A-Fa-f]{6});/g)) {
      const v = json.themes["graphite"]![m[1]!.replaceAll("-", "_")];
      assert.equal(v?.toUpperCase(), m[2]!.toUpperCase(), `--${m[1]}`);
      n++;
    }
    assert.ok(n >= 25);
  });

  for (const id of Object.keys(json.themes)) {
    it(`${id}: text tokens ≥ 4.5:1 on their surfaces, UI edges ≥ 3:1`, () => {
      const t = json.themes[id]!;
      for (const [f, b] of TEXT_PAIRS) assert.ok(contrast(t[f]!, t[b]!) >= 4.5, `${id}: ${f} on ${b} = ${contrast(t[f]!, t[b]!).toFixed(2)}`);
      for (const [f, b] of UI_PAIRS) assert.ok(contrast(t[f]!, t[b]!) >= 3, `${id}: ${f} on ${b} = ${contrast(t[f]!, t[b]!).toFixed(2)}`);
      // Warnings stay at least as visible as in graphite.
      const g = json.themes["graphite"]!;
      for (const [f, b] of [["attention", "attention_bg"], ["danger", "danger_bg"], ["text", "danger_bg"], ["text", "attention_bg"]] as const) {
        assert.ok(contrast(t[f]!, t[b]!) >= Math.min(4.5, contrast(g[f]!, g[b]!)), `${id}: ${f} on ${b}`);
      }
    });
  }
});

// ---- the stylesheets ---------------------------------------------------------------------------

function cssFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? cssFiles(join(dir, e.name)) : e.name.endsWith(".css") ? [join(dir, e.name)] : []));
}
const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, "");

/** Custom properties the stylesheets define per theme: themes.css + base.css's aliases and its signal overrides. */
function resolver(): (theme: string, name: string) => string | null {
  const base = strip(readFileSync("static/c2/base.css", "utf8"));
  const blocks = [...base.matchAll(/(:root(?:\[data-theme="([a-z]+)"\])?)\s*\{([^}]*)\}/g)];
  const defs = (theme: string): Map<string, string> => {
    const m = new Map<string, string>();
    for (const [k, v] of Object.entries(json.themes[theme]!)) m.set(k.replaceAll("_", "-"), v);
    for (const b of blocks) {
      if (b[2] !== undefined && b[2] !== theme) continue;
      for (const d of b[3]!.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) if (b[2] !== undefined || !m.has(d[1]!)) m.set(d[1]!, d[2]!.trim());
    }
    for (const b of blocks) if (b[2] === theme) for (const d of b[3]!.matchAll(/--([a-z0-9-]+):\s*([^;]+);/g)) m.set(d[1]!, d[2]!.trim());
    return m;
  };
  const maps = new Map(Object.keys(json.themes).map((t) => [t, defs(t)]));
  return (theme, name) => {
    let v = maps.get(theme)!.get(name) ?? null;
    for (let i = 0; i < 5 && v !== null; i++) {
      const r = v.match(/^var\(--([a-z0-9-]+)\)$/);
      if (!r) break;
      v = maps.get(theme)!.get(r[1]!) ?? null;
    }
    return v !== null && /^#[0-9A-Fa-f]{6}$/.test(v) ? v : v;
  };
}

/**
 * Rules that set both a background and a text colour from tokens: ≥ 4.5:1 in both themes. Disabled
 * controls are exempt (WCAG), and so is the key-hint chip (`.c-kbd`: Signal's board value is 4.49:1,
 * the hint is next to text that says the same; reported to the owner).
 */
const EXEMPT = /\[disabled\]|:disabled|^\.c-kbd$/;

describe("account theme: the extension's stylesheets in both themes", () => {
  const resolve = resolver();
  const files = cssFiles("static");

  it("every colour token a stylesheet uses is defined in both themes", () => {
    const local = new Set<string>();
    for (const m of readFileSync("../design/tokens.css", "utf8").matchAll(/--([a-z0-9-]+)\s*:/g)) local.add(m[1]!);
    for (const f of files) for (const m of strip(readFileSync(f, "utf8")).matchAll(/--([a-z0-9-]+)\s*:/g)) local.add(m[1]!);
    for (const f of files) {
      for (const m of strip(readFileSync(f, "utf8")).matchAll(/(?:^|[;{\s])(color|background(?:-color)?|border(?:-[a-z]+)?-color|border(?:-[a-z]+)?|outline(?:-color)?|fill|stroke|accent-color)\s*:[^;{}]*?var\(--([a-z0-9-]+)\)/g)) {
        for (const t of Object.keys(json.themes)) {
          const v = resolve(t, m[2]!);
          assert.ok(v !== null || local.has(m[2]!), `${f}: --${m[2]} undefined in ${t}`);
        }
      }
    }
  });

  it("no colour is hard-coded outside the token files (a theme couldn't change it)", () => {
    for (const f of files) {
      if (/c2[\\/](themes|tokens)\.css$/.test(f)) continue;
      const s = strip(readFileSync(f, "utf8"));
      // base.css's avatar hues are the same in both themes (themes.json "shared"); shadows are black.
      const allowed = /--id-\d(-bg)?:|rgb\(0 0 0 \/ \d+%\)/;
      for (const line of s.split("\n")) {
        if (allowed.test(line)) continue;
        assert.ok(!/#[0-9A-Fa-f]{3,8}\b/.test(line), `${f}: ${line.trim()}`);
      }
    }
  });

  for (const t of Object.keys(json.themes)) {
    it(`${t}: every rule's text on its own background is ≥ 4.5:1 (prompts, popup, setup, in-page)`, () => {
      let checked = 0;
      for (const f of files) {
        for (const r of strip(readFileSync(f, "utf8")).matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
          const sel = r[1]!.trim();
          if (EXEMPT.test(sel)) continue;
          const bg = r[2]!.match(/background(?:-color)?:\s*var\(--([a-z0-9-]+)\)/)?.[1];
          const fg = r[2]!.match(/(?:^|[;\s])color:\s*var\(--([a-z0-9-]+)\)/)?.[1];
          if (!bg || !fg) continue;
          const [a, b] = [resolve(t, fg), resolve(t, bg)];
          if (!a?.startsWith("#") || !b?.startsWith("#") || a.length !== 7 || b.length !== 7) continue;
          assert.ok(contrast(a, b) >= 4.5, `${f} ${sel}: --${fg} on --${bg} = ${contrast(a, b).toFixed(2)} in ${t}`);
          checked++;
        }
      }
      assert.ok(checked >= 10, `checked ${checked}`);
    });
  }

  it("selected rows: busy screens (popup) use the cream selection, in-page the orange one, text readable on both", () => {
    const popup = strip(readFileSync("static/popup.css", "utf8"));
    const inline = strip(readFileSync("static/inline.css", "utf8"));
    assert.match(popup, /\.p-row\.sel \{ background: var\(--selection-busy\); color: var\(--sel-text\); \}/);
    assert.match(popup, /\.p-copy\.sel \{ background: var\(--selection-busy\); color: var\(--sel-text\); \}/);
    assert.match(popup, /\.p-seg-btn\[aria-pressed="true"\] \{ background: var\(--selection-busy\); color: var\(--on-selection\); \}/);
    assert.match(inline, /\.inl-row:hover, \.inl-row:focus-visible \{ background: var\(--selection\);/);
    for (const t of Object.keys(json.themes)) {
      for (const bg of ["selection", "selection-busy"]) {
        for (const fg of ["sel-text", "sel-safe", "on-selection-muted", "selection-icon"]) {
          const c = contrast(resolve(t, fg)!, resolve(t, bg)!);
          // graphite's selection is dark and keeps its old colours (≥ 4.5 except the lilac icon hue, ≥ 3).
          assert.ok(c >= (fg === "selection-icon" ? 3 : 4.5), `${t}: --${fg} on --${bg} = ${c.toFixed(2)}`);
        }
      }
    }
  });

  it("focus rings drawn over a selection fill stay visible (≥ 3:1) in both themes", () => {
    assert.match(strip(readFileSync("static/inline.css", "utf8")), /\.inl-row:focus-visible \{ outline-color: var\(--sel-focus\); \}/);
    assert.match(strip(readFileSync("static/popup.css", "utf8")), /\.p-row\.sel :focus-visible \{ outline-color: var\(--sel-focus\); \}/);
    for (const t of Object.keys(json.themes)) {
      for (const bg of ["selection", "selection-busy"]) {
        const c = contrast(resolve(t, "sel-focus")!, resolve(t, bg)!);
        assert.ok(c >= 3, `${t}: --sel-focus on --${bg} = ${c.toFixed(2)}`);
      }
    }
    assert.equal(resolve("graphite", "sel-focus"), json.themes["graphite"]!["accent"], "graphite keeps its ring");
  });

  it("every extension page loads theme.js before its own script (the in-page iframes too)", () => {
    for (const f of [...readdirSync("static").map((n) => join("static", n)), ...readdirSync("static/pages").map((n) => join("static/pages", n))]) {
      if (!f.endsWith(".html") || f.endsWith("offscreen.html")) continue;
      const html = readFileSync(f, "utf8");
      // theme.js: a classic (blocking) script in <head>, before the page's own module script.
      const head = html.slice(0, html.indexOf("</head>"));
      assert.ok(head.includes(`<script src="${f.includes("pages") ? "../theme.js" : "theme.js"}"></script>`), f);
      assert.equal([...html.matchAll(/<script type="module" src="([^"]+)"><\/script>/g)].length, 1, f);
    }
  });
});

describe("the Kreatura look (docs/KREATURA-THEME-HANDOFF.md): fonts, titles, radius, focus ring, cut paper", () => {
  const files = cssFiles("static");
  const base = strip(readFileSync("static/c2/base.css", "utf8"));
  const all = files.map((f) => [f, strip(readFileSync(f, "utf8"))] as const);
  const K = ':root[data-theme="kreatura"]';

  it("base.css sets the Kreatura variables; graphite and signal don't", () => {
    const block = base.match(/^:root\[data-theme="kreatura"\] \{([^}]*)\}/m)?.[1];
    assert.ok(block);
    for (const d of [
      '--f-ui: "IBM Plex Mono", ui-monospace, monospace;',
      '--f-mono: "IBM Plex Mono", ui-monospace, monospace;',
      '--f-title: "Amatic SC", "IBM Plex Mono", ui-monospace, monospace;',
      "--r-xs: 0px; --r-sm: 0px; --r-md: 0px;",
      "--ring-w: 3px; --ring-style: dashed; --ring-off: 3px; --ring-inset: -3px;",
      "--cut: polygon(0.8% 6%, 99% 0%, 100% 94%, 0% 100%);",
    ]) assert.ok(block.includes(d), d);
    for (const v of ["--ring-w", "--ring-style", "--ring-off", "--ring-inset", "--cut", "--f-title"]) {
      assert.ok(!new RegExp(`^:root \\{[^}]*${v}:`, "m").test(base), `${v} set outside Kreatura`);
    }
  });

  it("the Kreatura fonts are declared once in base.css and named only by the Kreatura block (never fetched in graphite / signal)", () => {
    for (const [fam, w, file] of [
      ["IBM Plex Mono", 400, "IBMPlexMono-Regular"],
      ["IBM Plex Mono", 500, "IBMPlexMono-Medium"],
      ["IBM Plex Mono", 600, "IBMPlexMono-SemiBold"],
      ["IBM Plex Mono", 700, "IBMPlexMono-Bold"],
      ["Amatic SC", 700, "AmaticSC-Bold"],
    ] as const) {
      assert.ok(base.includes(`@font-face { font-family: "${fam}"; font-weight: ${w}; font-style: normal; font-display: block; src: url("fonts/${file}.ttf") format("truetype"); }`), `${fam} ${w}`);
    }
    for (const [f, s] of all) {
      const outside = s.replace(/@font-face \{[^}]*\}/g, "").replace(/:root\[data-theme="kreatura"\] \{[^}]*\}/, "");
      assert.doesNotMatch(outside, /Plex|Amatic/, f);
    }
  });

  it("every focus ring takes --ring-* with graphite's 2 px solid as the fallback; inset rings take --ring-inset", () => {
    let n = 0;
    for (const [f, s] of all) {
      for (const m of s.matchAll(/outline:\s*([^;}]+)[;}]/g)) {
        if (m[1]!.trim() === "none") continue;
        assert.match(m[1]!, /^var\(--ring-w, 2px\) var\(--ring-style, solid\) var\(--accent\)$/, `${f}: ${m[1]}`);
        n++;
      }
      for (const m of s.matchAll(/outline-offset:\s*([^;}]+)[;}]/g)) assert.match(m[1]!.trim(), /^var\(--ring-(off|inset), -?\d+px\)$/, `${f}: ${m[1]}`);
    }
    assert.ok(n >= 4, `${n} rings`);
  });

  it("no literal radius of 8 px or less outside Kreatura (circles excepted), so every one squares off", () => {
    for (const [f, s] of all) {
      for (const r of s.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        const m = r[2]!.match(/border-radius:\s*([1-8])px/);
        if (!m) continue;
        const sel = r[1]!.trim();
        // The slider thumb is a 16 px circle (radius = half its size); the slider track has its own Kreatura rule.
        if (/slider-thumb$/.test(sel)) {
          assert.match(r[2]!, new RegExp(`width: ${Number(m[1]) * 2}px; height: ${Number(m[1]) * 2}px`));
          continue;
        }
        assert.ok(sel.startsWith(K) || s.includes(`${K} ${sel} { border-radius: 0; }`), `${f}: ${sel} border-radius ${m[1]}px`);
      }
    }
  });

  it("every bold heading of 20 px or more is Amatic SC at round(1.55 x size), line height 0.95, +0.02 em", () => {
    let n = 0;
    for (const [f, s] of all) {
      for (const r of s.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
        const sel = r[1]!.trim();
        if (sel.startsWith(K) || sel.startsWith("@")) continue;
        const size = Number(r[2]!.match(/font-size:\s*(\d+)px/)?.[1] ?? 0);
        if (size < 20 || !/font-weight:\s*700/.test(r[2]!)) continue;
        const want = `${K} ${sel.split(",")[0]!.trim()}`;
        const k = [...s.matchAll(/([^{}]+)\{([^{}]*)\}/g)].find((x) => x[1]!.trim().startsWith(want));
        assert.ok(k, `${f}: no Kreatura title rule for ${sel}`);
        // round(1.55 x size), with the boards' one exception 30 -> 46 (handoff rule 1).
        const px = size === 30 ? 46 : Math.round(1.55 * size);
        assert.ok(k[2]!.includes(`font-family: var(--f-title); font-size: ${px}px; line-height: 0.95; letter-spacing: 0.02em;`), `${f}: ${sel}`);
        n++;
      }
    }
    assert.equal(n, 3, ".c-title, .p-h, .su-title");
    // .su-title's narrow size (24 px) and .p-h's smaller warning variants (18 px stay Plex Mono).
    assert.match(strip(readFileSync("static/pages/setup.css", "utf8")), /@media \(max-width: 560px\) \{\s*:root\[data-theme="kreatura"\] \.su-title \{ font-size: 37px; \}/);
    assert.match(strip(readFileSync("static/popup.css", "utf8")), /:root\[data-theme="kreatura"\] \.p-h:not\(\.p-h-att, \.p-h-dng\) \{/);
  });

  it("cut paper: primary fills are a clipped ::before layer in every state; key chips on them (translucent) are not", () => {
    const popup = strip(readFileSync("static/popup.css", "utf8"));
    for (const [css, el, inset] of [[base, ".c-btn.pri", "-1px"], [popup, ".p-fill", "0"]] as const) {
      const e = el.replaceAll(".", "\\.");
      assert.match(css, new RegExp(`:root\\[data-theme="kreatura"\\] ${e} \\{ position: relative; z-index: 0; background: transparent; \\}`));
      assert.match(css, new RegExp(`:root\\[data-theme="kreatura"\\] ${e}::before \\{ content: ""; position: absolute; inset: ${inset}; z-index: -1; background: var\\(--accent\\); clip-path: var\\(--cut\\); \\}`));
      assert.match(css, new RegExp(`:root\\[data-theme="kreatura"\\] ${e}:hover::before \\{ background: var\\(--accent-hover\\); \\}`));
      assert.doesNotMatch(css, new RegExp(`${e} \\.c-kbd \\{ clip-path`), "key chips on the primary are translucent: not cut");
    }
    assert.match(base, /:root\[data-theme="kreatura"\] \.c-btn\.pri:active::before \{ background: var\(--accent-pressed\); \}/);
    assert.match(base, /:root\[data-theme="kreatura"\] \.c-btn\.pri\[disabled\]::before \{ background: var\(--disabled-bg\); \}/);
    // Nothing else is clipped (outlines, text, icons and the selection never are).
    for (const [f, s] of all) for (const m of s.matchAll(/([^{}]+)\{[^{}]*clip-path: var\(--cut\)/g)) assert.ok(m[1]!.trim().startsWith(K), `${f}: ${m[1]}`);
  });
});

describe("account theme: paired kinds (D65, NM status + set_theme)", () => {
  function fake(answers: Record<string, unknown>) {
    const sent: Array<{ type: string; fields: Record<string, unknown> }> = [];
    return {
      sent,
      deps: {
        request: async (type: string, fields: Record<string, unknown>) => {
          sent.push({ type, fields });
          const a = answers[type];
          if (a instanceof Error) throw a;
          return a;
        },
        activeTabUrl: async () => null,
        copyToClipboard: async () => null,
      },
    };
  }

  it("status: `theme` read like a cached value, missing = graphite", async () => {
    assert.equal(statusTheme({ state: "unlocked", theme: "signal" }), "signal");
    assert.equal(statusTheme({ state: "locked", theme: "graphite" }), "graphite");
    assert.equal(statusTheme({ state: "unlocked" }), null, "no theme: keep the cache");
    assert.equal(statusTheme({ state: "unlocked", theme: "Signal" }), "graphite");
    assert.equal(statusTheme({ state: "unlocked", theme: "kreatura" }), "kreatura");
    assert.equal(statusTheme(null), null);
    assert.equal(statusTheme({ state: "unlocked", theme: 7 }), "graphite");
    const f = fake({ status: { state: "locked", theme: "signal" } });
    assert.deepEqual(await pairedVault(f.deps, "theme", {}), { theme: "signal" });
    assert.deepEqual(f.sent, [{ type: "status", fields: {} }]);
    assert.deepEqual(await pairedVault(fake({ status: { state: "unlocked" } }).deps, "theme", {}), { theme: null });
  });

  it("set_theme: {theme} → {changed}; unknown values and malformed answers refused", async () => {
    const f = fake({ set_theme: { changed: true } });
    assert.deepEqual(await pairedVault(f.deps, "setTheme", { theme: "signal" }), { changed: true, deviceState: null });
    assert.deepEqual(f.sent, [{ type: "set_theme", fields: { theme: "signal" } }]);
    assert.deepEqual(await pairedVault(fake({ set_theme: { changed: false } }).deps, "setTheme", { theme: "graphite" }), { changed: false, deviceState: null });
    await assert.rejects(pairedVault(f.deps, "setTheme", { theme: "dark" }), /unknown_value/);
    await assert.rejects(pairedVault(f.deps, "setTheme", { theme: "signal", x: 1 }), /bad_request/);
    await assert.rejects(pairedVault(fake({ set_theme: { changed: "yes" } }).deps, "setTheme", { theme: "signal" }), /bad_daemon_output/);
    await assert.rejects(pairedVault(fake({ set_theme: new Error("locked") }).deps, "setTheme", { theme: "signal" }), /locked/);
    assert.equal(setThemeChanged({ changed: false }), false);
    assert.equal(setThemeChanged({}), null);
  });
});

describe("account theme: Settings → Theme in the popup", () => {
  function deps(save: (t: ThemeId) => Promise<boolean>) {
    const applied: ThemeId[] = [];
    return { applied, d: { apply: (t: ThemeId) => applied.push(t), save } };
  }

  it("shows the choice at once and keeps it once saved", async () => {
    const { applied, d } = deps(async () => true);
    assert.deepEqual(await chooseTheme("graphite", "signal", d), { shown: "signal", failed: false });
    assert.deepEqual(applied, ["signal"]);
  });

  it("a failed save (offline, locked, refused) goes back and says so", async () => {
    for (const save of [async () => false, async () => Promise.reject(new Error("transport"))]) {
      const { applied, d } = deps(save);
      assert.deepEqual(await chooseTheme("graphite", "signal", d), { shown: "graphite", failed: true });
      assert.deepEqual(applied, ["signal", "graphite"]);
    }
  });

  it("choosing the theme already shown saves nothing", async () => {
    let saves = 0;
    const { applied, d } = deps(async () => {
      saves++;
      return true;
    });
    assert.deepEqual(await chooseTheme("signal", "signal", d), { shown: "signal", failed: false });
    assert.equal(saves, 0);
    assert.deepEqual(applied, []);
  });
});
