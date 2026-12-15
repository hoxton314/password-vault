// Shared by the web pages' build scripts (web/ceremony/build.mjs, web/viewer/build.mjs): content
// hashes, SRI, the workspace version and the self-hosted fonts of fonts.css.
//
// Fonts: each `url(fonts/<Name>.ttf)` in a bundled stylesheet becomes `url(fonts/<Name>.<hash>.ttf)`,
// relative to the stylesheet (both under /assets/), so the CSS hash (and its SRI) covers the font
// hashes too. The files come from crates/pvault-ui/fonts (unmodified upstream TTFs + their OFL texts).

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

/** The repository root. */
export const root = resolve(import.meta.dirname, "..", "..");
/** The bundled fonts (System C v2, shared with the desktop UI). */
export const fontDir = join(root, "crates", "pvault-ui", "fonts");
/** The licence texts published next to the fonts (SIL OFL 1.1 asks for the text to go with them). */
export const FONT_LICENCES = ["OFL-AmaticSC.txt", "OFL-FiraCode.txt", "OFL-IBMPlexMono.txt", "OFL-SpaceGrotesk.txt"];

/** First 16 hex of the SHA-256 of `b`: the content hash in asset names. */
export const hex = (b) => createHash("sha256").update(b).digest("hex").slice(0, 16);
/** Subresource Integrity value (sha384) of `b`. */
export const sri = (b) => `sha384-${createHash("sha384").update(b).digest("base64")}`;
/** Full SHA-256 hex, for the build log. */
export const sha256 = (b) => createHash("sha256").update(b).digest("hex");

/** `workspace.package.version` of Cargo.toml (api.md §1.4: `Pvault-Client: web/<version>`). */
export function workspaceVersion() {
  const toml = readFileSync(join(root, "Cargo.toml"), "utf8");
  const section = toml.split(/^\[workspace\.package\]$/m)[1] ?? "";
  const m = section.match(/^version\s*=\s*"(\d+\.\d+\.\d+)"/m);
  if (!m) throw new Error("workspace.package.version not found in Cargo.toml");
  return m[1];
}

/**
 * Replaces the font URLs in `cssText` with hashed names. Returns the new text and the fonts it names
 * (published name → bytes).
 */
export function hashFonts(cssText) {
  const fonts = new Map();
  const text = cssText.replace(/url\(\s*["']?(?:\.\/)?fonts\/([A-Za-z0-9-]+)\.ttf["']?\s*\)/g, (_, name) => {
    const bytes = readFileSync(join(fontDir, `${name}.ttf`));
    const published = `${name}.${hex(bytes)}.ttf`;
    fonts.set(published, bytes);
    return `url(fonts/${published})`;
  });
  if (fonts.size === 0) throw new Error("stylesheet: no fonts found");
  return { text, fonts };
}

/**
 * The stylesheet loads nothing but its own hashed fonts (no @import left, no image-set, no absolute
 * URL, no other url()). Throws with `what` in the message.
 */
export function checkCss(cssText, what) {
  if (/@import|image-set|https?:|\/\//.test(cssText)) throw new Error(`${what}: @import, image-set or an absolute URL in the bundle`);
  for (const m of cssText.matchAll(/url\(([^)]*)\)/g)) {
    if (!/^fonts\/[A-Za-z0-9-]+\.[0-9a-f]{16}\.ttf$/.test(m[1])) throw new Error(`${what} loads ${m[1]}`);
  }
}

/**
 * Writes the fonts (sorted by name) and the licence texts to `<out>/assets/fonts/`. Returns the list
 * of `[name, bytes]` written, fonts first, for the build log.
 */
export function writeFonts(out, fonts) {
  mkdirSync(join(out, "assets", "fonts"));
  const files = [...fonts.entries()].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  for (const lic of FONT_LICENCES) files.push([lic, readFileSync(join(fontDir, lic))]);
  for (const [name, bytes] of files) writeFileSync(join(out, "assets", "fonts", name), bytes);
  return files;
}
