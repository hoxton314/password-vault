// Builds the /ceremony page (api.md §1.10, §4.5) into dist/ (or the directory given with --out):
//
//   dist/ceremony.html                 served at GET /ceremony (Cache-Control: no-store)
//   dist/assets/ceremony.<hash>.js     served at GET /assets/… (immutable)
//   dist/assets/ceremony.<hash>.css
//   dist/assets/fonts/<Name>.<hash>.ttf  the self-hosted fonts the stylesheet names (../shared/fonts.css)
//   dist/assets/fonts/OFL-*.txt        their licences (SIL OFL 1.1 asks for the text to go with them)
//
//   node build.mjs [--out <dir>]
//
// Reproducible (TM-R43): pinned toolchain (package-lock.json, `npm ci`), no timestamps, no source
// maps, no absolute paths; the same sources and versions give byte-identical files (CI builds twice
// and compares). <hash> = first 16 hex of SHA-256 of the file; the HTML also carries SRI (sha384).
// No index.html and no bundle-manifest.json: `/` stays 404 and the manifest is the owner's signed
// file (TM-R7).

import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { checkCss, hashFonts, hex, sha256, sri, workspaceVersion, writeFonts } from "../shared/build-helpers.mjs";

const here = import.meta.dirname;

let out = join(here, "dist");
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out" && args[i + 1]) out = resolve(args[++i]);
  else {
    console.error("usage: node build.mjs [--out <dir>]");
    process.exit(2);
  }
}

// api.md §1.4: `Pvault-Client: <platform>/<semver>`; the page belongs to the web bundle.
const client = `web/${workspaceVersion()}`;

const common = {
  absWorkingDir: here,
  bundle: true,
  write: false,
  charset: "utf8",
  legalComments: "none",
  sourcemap: false,
  minify: true,
  logLevel: "warning",
};

const js = await build({
  ...common,
  entryPoints: ["src/main.ts"],
  platform: "browser",
  format: "esm",
  target: ["chrome122", "safari16", "firefox120"],
  define: { __PVAULT_CLIENT__: JSON.stringify(client) },
});
// ceremony.css @imports ../shared/{tokens,fonts}.css; esbuild inlines them. Font URLs stay external
// here and are content-hashed below.
const css = await build({
  ...common,
  entryPoints: ["src/ceremony.css"],
  loader: { ".css": "css" },
  external: ["*.ttf"],
  target: ["chrome122", "safari16"],
});

const one = (r) => {
  if (r.outputFiles.length !== 1) throw new Error("esbuild: expected one output file");
  return Buffer.from(r.outputFiles[0].contents);
};

const jsBytes = one(js);

// Fonts: hashed names relative to the stylesheet (../shared/build-helpers.mjs).
const { text: cssText, fonts } = hashFonts(one(css).toString("utf8"));
const cssBytes = Buffer.from(cssText, "utf8");

// The page must stay Trusted Types–safe and self-contained (api.md §1.10): no HTML sinks, no eval,
// nothing that points at another origin.
// The one absolute URL allowed in the JS is the SVG namespace (createElementNS for the icons: an XML
// namespace name, never fetched).
// Storage: none, except reading the account theme the viewer cached on this origin (src/theme.ts):
// one indexedDB.open, read-only, never a write, a delete or a new store (checked below).
const FORBIDDEN = [/\binnerHTML\b/, /\bouterHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\(/, /new Function\(/, /https?:\/\//, /localStorage|sessionStorage|document\.cookie|caches\.|serviceWorker|cookieStore/,
  /readwrite|deleteDatabase|createObjectStore|deleteObjectStore|\.put\(/,
  // Classes only. CSP style-src 'self' blocks a style attribute but not CSSOM writes (element.style,
  // cssText, constructed sheets), so this check is the guard for those.
  /\.style\b/, /["'`]style["'`]/, /[{,]\s*style\s*:/, /cssText|adoptedStyleSheets|CSSStyleSheet|insertRule/];
const jsText = jsBytes.toString("utf8").replace(/(["'`])http:\/\/www\.w3\.org\/2000\/svg\1/g, '""');
for (const re of FORBIDDEN) if (re.test(jsText)) throw new Error(`ceremony bundle contains ${re}`);
if ((jsText.match(/indexedDB/g) ?? []).length !== 1 || !jsText.includes("indexedDB.open(")) throw new Error("ceremony bundle: indexedDB other than the one theme read");
checkCss(cssText, "ceremony.css");
const jsName = `ceremony.${hex(jsBytes)}.js`;
const cssName = `ceremony.${hex(cssBytes)}.css`;

let html = readFileSync(join(here, "src", "ceremony.html"), "utf8");
for (const [k, v] of Object.entries({ "{{JS}}": jsName, "{{JS_SRI}}": sri(jsBytes), "{{CSS}}": cssName, "{{CSS_SRI}}": sri(cssBytes) })) {
  if (!html.includes(k)) throw new Error(`ceremony.html: ${k} missing`);
  html = html.replaceAll(k, v);
}

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "assets"), { recursive: true });
writeFileSync(join(out, "ceremony.html"), html);
writeFileSync(join(out, "assets", jsName), jsBytes);
writeFileSync(join(out, "assets", cssName), cssBytes);
const fontFiles = writeFonts(out, fonts);

for (const [name, bytes] of [["ceremony.html", Buffer.from(html)], [`assets/${jsName}`, jsBytes], [`assets/${cssName}`, cssBytes], ...fontFiles.map(([n, b]) => [`assets/fonts/${n}`, b])]) {
  console.log(`${sha256(bytes)}  ${name}`);
}
console.log(`built /ceremony (${client}) → ${out}`);
