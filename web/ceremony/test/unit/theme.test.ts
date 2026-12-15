// The account's UI theme on /ceremony (data-model §2.9): the cached-value rule (equal to the WASM's
// themeFromCache), the generated token CSS and the stylesheet's colours in every theme.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { test } from "node:test";
import { THEME_KEY, VIEWER_DB, VIEWER_STORE, themeFromCached } from "../../src/logic.js";

const json = JSON.parse(readFileSync("../../design/themes.json", "utf8")) as { default: string; themes: Record<string, Record<string, string>> };

test("cached theme: exactly 'signal' or 'kreatura' is that theme, anything else graphite (themeFromCache's rule)", () => {
  const vectors: ReadonlyArray<readonly [unknown, string]> = [
    ["signal", "signal"],
    ["kreatura", "kreatura"],
    ["Kreatura", "graphite"],
    ["kreatura ", "graphite"],
    [["kreatura"], "graphite"],
    ["graphite", "graphite"],
    [undefined, "graphite"],
    [null, "graphite"],
    ["", "graphite"],
    ["Signal", "graphite"],
    ["SIGNAL", "graphite"],
    ["signal ", "graphite"],
    ["signal\u0000", "graphite"],
    ["dark", "graphite"],
    [1, "graphite"],
    [{ theme: "signal" }, "graphite"],
    [["signal"], "graphite"],
    [new TextEncoder().encode("signal"), "graphite"],
  ];
  for (const [v, want] of vectors) assert.equal(themeFromCached(v), want, String(v));
});

test("reads the viewer's own key (web/viewer/src/device.ts), nothing from the URL", () => {
  const device = readFileSync("../viewer/src/device.ts", "utf8");
  assert.ok(device.includes(`export const DB_NAME = "${VIEWER_DB}";`));
  assert.ok(device.includes(`const STORE = "${VIEWER_STORE}";`));
  assert.ok(device.includes(`const THEME = "${THEME_KEY}";`));
  const theme = readFileSync("src/theme.ts", "utf8").replace(/\/\/.*$/gm, "");
  assert.ok(!/location|URLSearchParams|hash|search/.test(theme), "no URL input");
  assert.ok(!/readwrite|\.put\(|deleteDatabase|createObjectStore/.test(theme), "read-only");
});

test("web/shared/themes.css is current and bundled after tokens.css", async () => {
  const gen = (await import(pathToFileURL(resolve("../shared/gen-themes-css.mjs")).href)) as { themesCss(j: unknown): string };
  assert.equal(readFileSync("../shared/themes.css", "utf8"), gen.themesCss(json));
  assert.match(readFileSync("src/ceremony.css", "utf8"), /@import "\.\.\/\.\.\/shared\/tokens\.css";\n@import "\.\.\/\.\.\/shared\/themes\.css";/);
});

function lum(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * c[0]! + 0.7152 * c[1]! + 0.0722 * c[2]!;
}
const contrast = (a: string, b: string): number => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05);

for (const id of Object.keys(json.themes)) {
  test(`${id}: the warnings and every rule's token text stay readable (≥ 4.5:1)`, () => {
    const t = json.themes[id]!;
    const val = (n: string): string | undefined => t[n.replaceAll("-", "_")];
    const css = readFileSync("src/ceremony.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
    const shared = readFileSync("../shared/tokens.css", "utf8") + readFileSync("../shared/kreatura.css", "utf8");
    for (const m of css.matchAll(/var\(--([a-z0-9-]+)\)/g)) assert.ok(val(m[1]!) !== undefined || shared.includes(`--${m[1]}:`), `--${m[1]} in ${id}`);
    assert.ok(!/#[0-9A-Fa-f]{6}/.test(css), "no hard-coded colour");
    for (const [f, b] of [["danger", "danger_bg"], ["attention", "attention_bg"], ["safe", "safe_bg"], ["text", "danger_bg"], ["text", "attention_bg"], ["text", "surface"], ["text_muted", "surface"], ["secret_digit", "sunken"], ["on_accent", "accent"]] as const) {
      assert.ok(contrast(t[f]!, t[b]!) >= 4.5, `${f} on ${b} in ${id}`);
    }
    for (const r of css.matchAll(/([^{}]+)\{([^{}]*)\}/g)) {
      if (/disabled/.test(r[1]!)) continue;
      const bg = r[2]!.match(/background(?:-color)?:\s*var\(--([a-z0-9-]+)\)/)?.[1];
      const fg = r[2]!.match(/(?:^|[;\s])color:\s*var\(--([a-z0-9-]+)\)/)?.[1];
      if (!bg || !fg || !val(bg) || !val(fg)) continue;
      assert.ok(contrast(val(fg)!, val(bg)!) >= 4.5, `${r[1]!.trim()}: ${fg} on ${bg} in ${id}`);
    }
  });
}

// The Kreatura look (docs/KREATURA-THEME-HANDOFF.md "The Kreatura look"): fonts, titles, radius, focus
// ring and cut paper, all under :root[data-theme="kreatura"]; graphite and signal keep their look.
test("kreatura look: only kreatura.css names the Kreatura fonts, and it sets every rule's variables", () => {
  const strip = (s: string): string => s.replace(/\/\*[\s\S]*?\*\//g, "");
  const k = strip(readFileSync("../shared/kreatura.css", "utf8"));
  const block = k.match(/^:root\[data-theme="kreatura"\] \{([^}]*)\}/m)?.[1];
  assert.ok(block, "one :root[data-theme=kreatura] block");
  assert.equal(strip(k).replace(/:root\[data-theme="kreatura"\] \{[^}]*\}/, "").trim(), "", "nothing else in kreatura.css");
  for (const d of [
    /--font-ui: "IBM Plex Mono",/,
    /--font-mono: "IBM Plex Mono",/,
    /--font-title: "Amatic SC",/,
    /--r-sm: 0px;/,
    /--r-md: 0px;/,
    /--ring-w: 3px;/,
    /--ring-style: dashed;/,
    /--ring-off: 3px;/,
    /--ring-c: var\(--accent\);/,
    /--cut: polygon\(0\.8% 6%, 99% 0%, 100% 94%, 0% 100%\);/,
  ]) assert.match(block, d);
  // Graphite / signal never name the Kreatura families, so those pages never fetch them.
  const page = strip(readFileSync("src/ceremony.css", "utf8"));
  for (const f of [strip(readFileSync("../shared/tokens.css", "utf8")), page]) assert.doesNotMatch(f, /Plex|Amatic/);
  const fonts = strip(readFileSync("../shared/fonts.css", "utf8"));
  for (const [fam, w, file] of [["IBM Plex Mono", 400, "IBMPlexMono-Regular"], ["IBM Plex Mono", 500, "IBMPlexMono-Medium"], ["IBM Plex Mono", 700, "IBMPlexMono-Bold"], ["Amatic SC", 700, "AmaticSC-Bold"]] as const) {
    assert.ok(fonts.includes(`font-family: "${fam}";\n  font-style: normal;\n  font-weight: ${w};\n  font-display: swap;\n  src: url(fonts/${file}.ttf)`), `${fam} ${w}`);
  }
  assert.match(page, /@import "\.\.\/\.\.\/shared\/fonts\.css";\n@import "\.\.\/\.\.\/shared\/kreatura\.css";/);
});

test("kreatura look: every focus ring takes --ring-* (graphite's 2 px solid as the fallback), titles and the primary fill", () => {
  const css = readFileSync("src/ceremony.css", "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
  let rings = 0;
  for (const m of css.matchAll(/outline:\s*([^;]+);/g)) {
    if (m[1] === "none") continue;
    assert.match(m[1]!, /^var\(--ring-w, 2px\) var\(--ring-style, solid\) /, m[1]);
    rings++;
  }
  assert.ok(rings >= 1);
  for (const m of css.matchAll(/outline-offset:\s*([^;]+);/g)) assert.match(m[1]!, /^var\(--ring-off, \d+px\)$/, m[1]);
  assert.doesNotMatch(css, /border-radius:\s*[1-8]px/, "literal radii of 8 px or less would stay round in Kreatura");
  assert.match(css, /:root\[data-theme="kreatura"\] h1 \{ font-family: var\(--font-title\); font-size: 37px; line-height: 0\.95; letter-spacing: 0\.02em; \}/);
  assert.match(css, /:root\[data-theme="kreatura"\] \.btn-primary::before \{[^}]*background: var\(--accent\); clip-path: var\(--cut\); \}/);
  for (const st of [":hover", ":active", ":disabled"]) assert.match(css, new RegExp(`:root\\[data-theme="kreatura"\\] \\.btn-primary${st}::before \\{ [^}]*background: var`), st);
});
