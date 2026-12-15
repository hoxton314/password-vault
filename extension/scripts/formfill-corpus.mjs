// The classifier's fixture corpus (docs/spec/form-fill.md §8): loads every page under
// test/forms/{pl,en}/ in Chromium (real layout), runs the content script's extraction
// (src/content/form-record.ts) and writes the records with the pages' expectations to
// crates/pvault-core/tests/formfill/corpus.json, which the core's test and trainer read.
//
//   node scripts/formfill-corpus.mjs            write the corpus, print the label-extraction check
//   node scripts/formfill-corpus.mjs --check    fail if the written corpus is out of date
//   node scripts/formfill-corpus.mjs --baseline also score the pre-F1 attribute detector (detect.ts
//                                               as of master 2249ed6) on the same pages
//
// Environment: PVAULT_CHROMIUM=<binary>, else Playwright's Chromium in PLAYWRIGHT_BROWSERS_PATH
// (default: PVAULT_PLAYWRIGHT_BROWSERS from local.env, if set).
// The `data-fx` / `data-fx-form` markers are read here, by the harness, never by the extraction.

import { existsSync, readFileSync, readdirSync, writeFileSync, mkdirSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";
import { localSetting } from "../../scripts/lib/local-env.mjs";

const ext = resolve(import.meta.dirname, "..");
const root = resolve(ext, "..");
const out = join(root, "crates/pvault-core/tests/formfill/corpus.json");
const args = new Set(process.argv.slice(2));

if (!process.env.PVAULT_CHROMIUM && !process.env.PLAYWRIGHT_BROWSERS_PATH && localSetting("PVAULT_PLAYWRIGHT_BROWSERS")) {
  process.env.PLAYWRIGHT_BROWSERS_PATH = localSetting("PVAULT_PLAYWRIGHT_BROWSERS");
}

async function bundle(source) {
  const r = await build({
    stdin: { contents: source, resolveDir: ext, loader: "ts" },
    bundle: true,
    write: false,
    format: "iife",
    target: "es2022",
    define: { __PVAULT_DEV__: "false" },
  });
  return r.outputFiles[0].text;
}

const scanScript = await bundle(`
import { buildScan } from "./src/content/form-record.ts";
window.__pvScan = () => {
  const s = buildScan(document);
  return {
    record: s.record,
    fx: s.inputs.map((g) => g.map((i) => i.getAttribute("data-fx"))),
    forms: s.inputs.map((g) => (g[0] && g[0].form ? g[0].form.getAttribute("data-fx-form") : null)),
  };
};`);

const baselineScript = args.has("--baseline") && existsSync(join(ext, "scripts/formfill-baseline-detect.ts"))
  ? await bundle(`
import { detectFields } from "./scripts/formfill-baseline-detect.ts";
window.__pvBaseline = () => {
  const d = detectFields(document);
  const out = {};
  for (const l of d.logins) {
    out[l.password.getAttribute("data-fx")] = l.kind === "new" ? "new_password" : "current_password";
    if (l.username) out[l.username.getAttribute("data-fx")] = "username";
  }
  for (const o of d.otp) out[o.getAttribute("data-fx")] = "otp";
  return out;
};`)
  : null;

function pages() {
  const list = [];
  for (const lang of ["pl", "en"]) {
    const dir = join(ext, "test/forms", lang);
    for (const f of readdirSync(dir).filter((n) => n.endsWith(".html")).sort()) {
      list.push({ lang, name: `${lang}/${f.replace(/\.html$/, "")}`, html: join(dir, f), json: join(dir, f.replace(/\.html$/, ".json")) });
    }
  }
  return list;
}

const norm = (s) => s.toLowerCase().replace(/[*:()]/g, " ").replace(/\s+/g, " ").trim();

// Imported after PLAYWRIGHT_BROWSERS_PATH is set: playwright-core reads it at load time.
const { chromium } = await import("playwright-core");
const executablePath = process.env.PVAULT_CHROMIUM;
const browser = await chromium.launch(executablePath ? { executablePath } : { channel: "chromium" });
const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 }, locale: "pl-PL" });
const corpus = { pages: [] };
let labelsWanted = 0;
let labelsOk = 0;
const labelMisses = [];
const base = { total: 0, strict: 0, lenient: 0 };
for (const p of pages()) {
  const exp = JSON.parse(readFileSync(p.json, "utf8"));
  const page = await ctx.newPage();
  await page.route("**/*", (route) => (route.request().url().startsWith("file:") ? route.continue() : route.abort()));
  await page.goto(pathToFileURL(p.html).href);
  await page.waitForTimeout(150); // let small inline scripts (shadow roots, floating labels) settle
  await page.addScriptTag({ content: scanScript });
  const scan = await page.evaluate(() => window.__pvScan());
  const groups = scan.record.groups.map((g, gi) => {
    const letter = scan.forms[gi];
    const intent = exp.forms?.[letter ?? "document"] ?? "other";
    const fields = g.fields.map((f, fi) => {
      const fx = scan.fx[gi][fi];
      const e = fx !== null ? exp.fields[fx] : undefined;
      if (!e) throw new Error(`${p.name}: candidate input without an expectation (data-fx=${fx})`);
      if (e.label && f.visible) {
        labelsWanted++;
        const got = norm(f.label || f.placeholder);
        if (got.includes(norm(e.label)) || (norm(e.label).includes(got) && got.length > 2)) labelsOk++;
        else labelMisses.push(`${p.name}#${fx}: want "${e.label}", got "${f.label}" (${f.label_source})`);
      }
      const hidden = e.type === "hidden";
      const idf = { fx, type: hidden ? "other" : e.type, hidden, accept: e.accept ?? [] };
      // F3 (form-fill.md §11.10): the identity type, `none` when absent.
      if (!hidden && e.id && e.id !== "none") idf.id = e.id;
      if (!hidden && e.id_accept?.length) idf.id_accept = e.id_accept;
      // F4 (form-fill.md §12.10): the card type, `none` when absent.
      if (!hidden && e.cc && e.cc !== "none") idf.cc = e.cc;
      if (!hidden && e.cc_accept?.length) idf.cc_accept = e.cc_accept;
      return idf;
    });
    return { intent, fields };
  });
  if (baselineScript) {
    await page.addScriptTag({ content: baselineScript });
    const got = await page.evaluate(() => window.__pvBaseline());
    for (const g of groups) {
      for (const f of g.fields) {
        const t = got[f.fx] ?? "other";
        base.total++;
        const ok = t === f.type || f.accept.includes(t);
        if (ok) base.strict++;
        if (ok || (t === "new_password" && f.type === "confirm_password")) base.lenient++;
      }
    }
  }
  corpus.pages.push({ name: p.name, lang: p.lang, record: scan.record, expect: groups });
  await page.close();
}
await browser.close();

const text = `${JSON.stringify(corpus, null, 1)}\n`;
console.log(`pages: ${corpus.pages.length}, fields: ${corpus.pages.reduce((n, p) => n + p.expect.reduce((m, g) => m + g.fields.length, 0), 0)}`);
console.log(`visible labels extracted: ${labelsOk}/${labelsWanted}`);
for (const m of labelMisses) console.log(`  label miss ${m}`);
if (baselineScript) {
  const pct = (n) => ((100 * n) / base.total).toFixed(1);
  console.log(`baseline (attribute detector): ${base.strict}/${base.total} = ${pct(base.strict)}% strict, ${pct(base.lenient)}% counting confirm as new`);
}
if (args.has("--check")) {
  const old = existsSync(out) ? readFileSync(out, "utf8") : "";
  if (old !== text) {
    console.error(`${out} is out of date: run node scripts/formfill-corpus.mjs`);
    process.exit(1);
  }
} else {
  mkdirSync(resolve(out, ".."), { recursive: true });
  writeFileSync(out, text);
  console.log(`wrote ${out}`);
}
