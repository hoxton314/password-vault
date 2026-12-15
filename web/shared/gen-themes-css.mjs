// Writes the colour tokens of every UI theme (design/themes.json, data-model §2.9 `vault_settings.theme`)
// as CSS custom properties, for the web pages and the extension:
//
//   web/shared/themes.css            bundled into /ceremony and the viewer (after tokens.css)
//   extension/static/c2/themes.css   imported by the extension's c2/base.css (after tokens.css)
//
//   node web/shared/gen-themes-css.mjs           write both files
//   node web/shared/gen-themes-css.mjs --check   exit 1 if either file differs from design/themes.json
//
// Graphite (the default) is `:root`; every other theme is `:root[data-theme="<id>"]`, so a page
// switches theme by setting one attribute on <html>. Token names are themes.json's in kebab-case
// (`text_muted` → `--text-muted`). Both files are committed; the unit tests of the extension and the
// pages also compare them with themes.json.

import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

const root = resolve(import.meta.dirname, "..", "..");

/** The CSS text for a parsed themes.json. Pure. */
export function themesCss(json) {
  const def = json.default;
  const ids = Object.keys(json.themes);
  if (!ids.includes(def)) throw new Error(`themes.json: default "${def}" is not a theme`);
  const block = (selector, tokens) => {
    const lines = [];
    for (const [name, value] of Object.entries(tokens)) {
      if (name === "label") continue;
      if (!/^[a-z][a-z0-9_]*$/.test(name)) throw new Error(`themes.json: bad token name ${name}`);
      if (!/^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$/.test(value)) throw new Error(`themes.json: bad value ${name}: ${value}`);
      lines.push(`  --${name.replaceAll("_", "-")}: ${value};`);
    }
    return `${selector} {\n${lines.join("\n")}\n}\n`;
  };
  let out =
    "/* Generated from design/themes.json by web/shared/gen-themes-css.mjs: don't edit by hand.\n" +
    "   The account's UI theme (data-model §2.9): graphite is the default (:root), any other theme is\n" +
    '   selected with <html data-theme="<id>">. Only colour tokens change, never layout or wording. */\n';
  out += block(":root", json.themes[def]);
  for (const id of ids) {
    if (id === def) continue;
    if (!/^[a-z]+$/.test(id)) throw new Error(`themes.json: bad theme id ${id}`);
    out += block(`:root[data-theme="${id}"]`, json.themes[id]);
  }
  return out;
}

export const TARGETS = [join(root, "web", "shared", "themes.css"), join(root, "extension", "static", "c2", "themes.css")];

if (import.meta.url === `file://${process.argv[1]}`) {
  const css = themesCss(JSON.parse(readFileSync(join(root, "design", "themes.json"), "utf8")));
  const check = process.argv.includes("--check");
  let bad = 0;
  for (const t of TARGETS) {
    if (check) {
      let cur = "";
      try {
        cur = readFileSync(t, "utf8");
      } catch {
        // missing counts as different
      }
      if (cur !== css) {
        console.error(`${t} differs from design/themes.json: run node web/shared/gen-themes-css.mjs`);
        bad++;
      }
    } else writeFileSync(t, css);
  }
  process.exit(bad ? 1 : 0);
}
