// D15: nothing outside src/platform/ touches the browser extension API.
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { describe, it } from "node:test";

interface Checker {
  check(srcDir: string): Array<{ file: string; line: number }>;
  forbiddenUses(source: string): number[];
}

// Compiled to build/test/test/unit/; the script and the sources stay where they are.
const extensionDir = new URL("../../../../", import.meta.url);
const checker = (await import(new URL("scripts/check-platform.mjs", extensionDir).href)) as Checker;

describe("platform boundary (D15)", () => {
  it("no file outside src/platform/ uses chrome.*", () => {
    assert.deepEqual(checker.check(fileURLToPath(new URL("src", extensionDir))), []);
  });
  it("the checker finds uses in code and ignores comments, strings and properties", () => {
    const src = [
      "const a = chrome.runtime.id; // chrome.x",
      'const s = "chrome.storage";',
      "const t = `${chrome.tabs} ${ {a: 1}.a }`; x.chrome = 1;",
      "/** `chrome.x` */ function f() { return `${y}`; }",
      "globalThis.chrome; const { runtime } = chrome;",
    ].join("\n");
    assert.deepEqual(checker.forbiddenUses(src), [1, 3, 5]);
  });
});
