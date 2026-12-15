// Design v3 foundation (board 14): build.mjs copies the System C v2 tokens, fonts (+ OFL licences) and
// key mark from their single sources into dist/<cfg>/c2/, and extension pages render with them: Space
// Grotesk for UI text, Fira Code for mono, the token background. No network, no CDN (CSP, TM-R43).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { after, before, describe, it } from "node:test";
import { type Launched, EXTENSION_DIR, EXTENSION_ORIGIN, launch } from "./support.js";

const ROOT = fileURLToPath(new URL("../../../../", import.meta.url));

const COPIES: ReadonlyArray<readonly [string, string]> = [
  ["design/tokens.css", "c2/tokens.css"],
  ["design/mark/key-master.svg", "c2/mark.svg"],
  ["design/mark/key-small.svg", "c2/mark-small.svg"],
  ...[
    "SpaceGrotesk-Regular.ttf",
    "SpaceGrotesk-Medium.ttf",
    "SpaceGrotesk-Bold.ttf",
    "FiraCode-Regular.ttf",
    "FiraCode-Medium.ttf",
    "FiraCode-SemiBold.ttf",
    "OFL-SpaceGrotesk.txt",
    "OFL-FiraCode.txt",
    "IBMPlexMono-Regular.ttf",
    "IBMPlexMono-Medium.ttf",
    "IBMPlexMono-SemiBold.ttf",
    "IBMPlexMono-Bold.ttf",
    "AmaticSC-Bold.ttf",
    "OFL-IBMPlexMono.txt",
    "OFL-AmaticSC.txt",
  ].map((f) => [`crates/pvault-ui/fonts/${f}`, `c2/fonts/${f}`] as const),
];

describe("design v3 foundation (C v2 assets)", () => {
  let ext: Launched;

  before(async () => {
    ext = await launch();
  });

  after(async () => {
    await ext?.close();
  });

  it("dist carries byte-identical copies of the tokens, fonts, licences and mark", () => {
    for (const [src, dst] of COPIES) {
      assert.ok(readFileSync(join(ROOT, src)).equals(readFileSync(join(EXTENSION_DIR, dst))), `${dst} differs from ${src}`);
    }
  });

  for (const path of ["popup.html", "pages/setup.html", "notify.html"]) {
    it(`${path} renders in Space Grotesk / Fira Code on the token background`, async () => {
      const page = await ext.context.newPage();
      const failed: string[] = [];
      page.on("requestfailed", (r) => failed.push(r.url()));
      await page.goto(`${EXTENSION_ORIGIN}/${path}`);
      const r = await page.evaluate(async () => {
        const probe = document.createElement("span");
        probe.className = "c-mono";
        probe.textContent = "git.example.com";
        document.body.append(probe);
        // font-display: block; make sure both faces were really fetched and decoded.
        await Promise.all([document.fonts.load('400 14px "Space Grotesk"'), document.fonts.load('400 13px "Fira Code"')]);
        await document.fonts.ready;
        const body = getComputedStyle(document.body);
        return {
          family: body.fontFamily,
          mono: getComputedStyle(probe).fontFamily,
          bg: getComputedStyle(document.documentElement).backgroundColor,
          tokenBg: getComputedStyle(document.documentElement).getPropertyValue("--bg").trim(),
          ui: document.fonts.check('400 14px "Space Grotesk"'),
          fira: document.fonts.check('400 13px "Fira Code"'),
          loaded: ((): string[] => {
            const out: string[] = [];
            document.fonts.forEach((f) => {
              if (f.status === "loaded") out.push(`${f.family} ${f.weight}`);
            });
            return out;
          })(),
        };
      });
      assert.match(r.family, /^"?Space Grotesk"?,/);
      assert.match(r.mono, /^"?Fira Code"?,/);
      assert.equal(r.tokenBg, "#0F1115");
      assert.equal(r.bg, "rgb(15, 17, 21)");
      assert.ok(r.ui && r.fira, `fonts not available: ${JSON.stringify(r)}`);
      assert.ok(r.loaded.includes('"Space Grotesk" 400') || r.loaded.includes("Space Grotesk 400"), `loaded: ${r.loaded.join(", ")}`);
      assert.deepEqual(failed, []);
      await page.close();
    });
  }
});
