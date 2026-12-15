// Builds the web viewer (`/`, api.md §1.10, §4.16) into dist/ (or the directory given with --out):
//
//   dist/index.html                          served at GET / (Cache-Control: no-store)
//   dist/assets/viewer.<hash>.js             the page + the wasm-bindgen glue, one ES module
//   dist/assets/viewer.<hash>.css
//   dist/assets/pvault_wasm_bg.<hash>.wasm   the WASM core (fetched with SRI by the page)
//   dist/assets/fonts/<Name>.<hash>.ttf      the self-hosted fonts (../shared/fonts.css) + OFL texts
//
//   node build.mjs [--out <dir>] [--wasm <dir>]
//
// `--wasm` is the output of build-wasm.sh (`pvault_wasm.js` + `pvault_wasm_bg.wasm`, wasm-bindgen
// `--target web`; default ./wasm). Reproducible (TM-R43): pinned toolchain (package-lock.json),
// no timestamps, no source maps, no absolute paths; the same sources, WASM and versions give
// byte-identical files. <hash> = first 16 hex of SHA-256 of the file; the HTML carries SRI (sha384)
// for the JS and CSS, and the JS carries the WASM's SRI (fetch `integrity`). No
// bundle-manifest.json: that is the owner's signed file (TM-R7).

import { existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { build } from "esbuild";
import { checkCss, hashFonts, hex, sha256, sri, workspaceVersion, writeFonts } from "../shared/build-helpers.mjs";
import { checkBundle } from "./scripts/bundle-checks.mjs";

const here = import.meta.dirname;

let out = join(here, "dist");
let wasmDir = join(here, "wasm");
const args = process.argv.slice(2);
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--out" && args[i + 1]) out = resolve(args[++i]);
  else if (args[i] === "--wasm" && args[i + 1]) wasmDir = resolve(args[++i]);
  else {
    console.error("usage: node build.mjs [--out <dir>] [--wasm <dir>]");
    process.exit(2);
  }
}
const glue = join(wasmDir, "pvault_wasm.js");
const wasmFile = join(wasmDir, "pvault_wasm_bg.wasm");
if (!existsSync(glue) || !existsSync(wasmFile)) {
  console.error(`no WASM in ${wasmDir}: run ./build-wasm.sh first (or pass --wasm <dir>)`);
  process.exit(1);
}

// api.md §1.4: `Pvault-Client: <platform>/<semver>`; the viewer is the web bundle.
const client = `web/${workspaceVersion()}`;

const wasmBytes = readFileSync(wasmFile);
const wasmName = `pvault_wasm_bg.${hex(wasmBytes)}.wasm`;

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
  alias: { "pvault-wasm-glue": glue },
  define: {
    __PVAULT_CLIENT__: JSON.stringify(client),
    __WASM_PATH__: JSON.stringify(`/assets/${wasmName}`),
    __WASM_SRI__: JSON.stringify(sri(wasmBytes)),
  },
});
const css = await build({
  ...common,
  entryPoints: ["src/viewer.css"],
  loader: { ".css": "css" },
  external: ["*.ttf"],
  target: ["chrome122", "safari16"],
});

const one = (r) => {
  if (r.outputFiles.length !== 1) throw new Error("esbuild: expected one output file");
  return Buffer.from(r.outputFiles[0].contents);
};

const jsBytes = one(js);
const { text: cssText, fonts } = hashFonts(one(css).toString("utf8"));
const cssBytes = Buffer.from(cssText, "utf8");

// The bundle rules (scripts/bundle-checks.mjs, tested by scripts/bundle-checks.test.mjs): the bundle
// checked is the final one, the page's code and the wasm-bindgen glue together.
checkBundle(jsBytes.toString("utf8"));
checkCss(cssText, "viewer.css");

const jsName = `viewer.${hex(jsBytes)}.js`;
const cssName = `viewer.${hex(cssBytes)}.css`;

let html = readFileSync(join(here, "src", "index.html"), "utf8");
for (const [k, v] of Object.entries({ "{{JS}}": jsName, "{{JS_SRI}}": sri(jsBytes), "{{CSS}}": cssName, "{{CSS_SRI}}": sri(cssBytes) })) {
  if (!html.includes(k)) throw new Error(`index.html: ${k} missing`);
  html = html.replaceAll(k, v);
}
if (/\sstyle=|<script>|<script(?![^>]*\bsrc=)|\son[a-z]+=/i.test(html)) throw new Error("index.html: inline script, style or handler");

rmSync(out, { recursive: true, force: true });
mkdirSync(join(out, "assets"), { recursive: true });
writeFileSync(join(out, "index.html"), html);
writeFileSync(join(out, "assets", jsName), jsBytes);
writeFileSync(join(out, "assets", cssName), cssBytes);
writeFileSync(join(out, "assets", wasmName), wasmBytes);
const fontFiles = writeFonts(out, fonts);

for (const [name, bytes] of [
  ["index.html", Buffer.from(html)],
  [`assets/${jsName}`, jsBytes],
  [`assets/${cssName}`, cssBytes],
  [`assets/${wasmName}`, wasmBytes],
  ...fontFiles.map(([n, b]) => [`assets/fonts/${n}`, b]),
]) {
  console.log(`${sha256(bytes)}  ${name}`);
}
console.log(`built the web viewer (${client}) → ${out}`);
