// D15: only src/platform/ may touch the browser extension API. Fails if any other file under src/ uses
// the identifier `chrome` in code (a Firefox `browser` global would be added here when D15's port lands). Comments and strings don't count: it tokenizes with
// the TypeScript scanner rather than grepping.
//
//   node scripts/check-platform.mjs        (part of `npm run lint`; also run by the unit tests)

import { readdirSync, readFileSync } from "node:fs";
import { join, relative, sep } from "node:path";
import ts from "typescript";

const FORBIDDEN = new Set(["chrome"]);
const GLOBALS = new Set(["globalThis", "window", "self"]);

function* files(dir) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) yield* files(p);
    else if (/\.(ts|mts|js|mjs)$/.test(e.name)) yield p;
  }
}

/** Uses of a forbidden identifier in `source`, as 1-based line numbers. */
export function forbiddenUses(source) {
  const scanner = ts.createScanner(ts.ScriptTarget.Latest, /* skipTrivia */ true, ts.LanguageVariant.Standard, source);
  const lines = [];
  let prev = ts.SyntaxKind.Unknown;
  let prevValue = "";
  let beforeDot = "";
  // Brace stack: "t" for a `${` of a template literal, "b" for an ordinary `{`.
  const braces = [];
  for (let t = scanner.scan(); t !== ts.SyntaxKind.EndOfFileToken; t = scanner.scan()) {
    if (t === ts.SyntaxKind.TemplateHead) braces.push("t");
    else if (t === ts.SyntaxKind.OpenBraceToken) braces.push("b");
    else if (t === ts.SyntaxKind.CloseBraceToken) {
      // The `}` closing a template substitution continues the template, not code.
      if (braces.pop() === "t") {
        t = scanner.reScanTemplateToken(false);
        if (t === ts.SyntaxKind.TemplateMiddle) braces.push("t");
      }
    }
    // `x.chrome` is a property of something else, except on the global object (`globalThis.chrome`).
    if (
      t === ts.SyntaxKind.Identifier &&
      FORBIDDEN.has(scanner.getTokenValue()) &&
      (prev !== ts.SyntaxKind.DotToken || GLOBALS.has(beforeDot))
    ) {
      const line = source.slice(0, scanner.getTokenStart()).split("\n").length;
      if (lines.at(-1) !== line) lines.push(line);
    }
    if (t === ts.SyntaxKind.DotToken || t === ts.SyntaxKind.QuestionDotToken) {
      beforeDot = prev === ts.SyntaxKind.Identifier ? prevValue : "";
      t = ts.SyntaxKind.DotToken;
    }
    prevValue = t === ts.SyntaxKind.Identifier ? scanner.getTokenValue() : "";
    prev = t;
  }
  return lines;
}

/** Violations under `srcDir`: [{file, line}]. */
export function check(srcDir) {
  const out = [];
  for (const f of files(srcDir)) {
    const rel = relative(srcDir, f);
    if (rel.split(sep)[0] === "platform") continue;
    for (const line of forbiddenUses(readFileSync(f, "utf8"))) out.push({ file: rel, line });
  }
  return out;
}

if (process.argv[1] && import.meta.filename === process.argv[1]) {
  const v = check(join(import.meta.dirname, "..", "src"));
  for (const x of v) console.error(`src/${x.file}:${x.line}: browser API used outside src/platform/ (D15)`);
  if (v.length) process.exit(1);
  console.log("platform boundary: ok");
}
