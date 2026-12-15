// Design screenshots for comparing with the board 14 states by eye (design v3). Written only when
// PVAULT_SHOTS or PVAULT_SHOTS_DIR names a directory (e.g. under PVAULT_SHOTS_ROOT from
// local.env), never into the repo; never part of an assertion.

import { mkdirSync } from "node:fs";
import { join } from "node:path";
import type { Page } from "playwright-core";

export async function shot(page: Page, name: string): Promise<void> {
  const dir = process.env["PVAULT_SHOTS"] ?? process.env["PVAULT_SHOTS_DIR"];
  if (!dir) return;
  mkdirSync(dir, { recursive: true });
  await page.evaluate(() => document.fonts.ready.then(() => undefined));
  await page.waitForTimeout(150);
  await page.screenshot({ path: join(dir, `${name}.png`) });
}

/** A dark synthetic site: the page's own colours only, nothing of ours changes with them. */
export const DARK_CSS =
  "html{background:#0D1117;color:#E6EDF3;color-scheme:dark;font-family:system-ui,sans-serif}" +
  "input{background:#0D1117;color:#E6EDF3;border:2px solid #58A6FF;border-radius:6px;height:36px;padding:0 8px}";
/** The light counterpart. */
export const LIGHT_CSS =
  "html{background:#FFFFFF;color:#1F2328;color-scheme:light;font-family:system-ui,sans-serif}" +
  "input{background:#FFF;color:#1F2328;border:2px solid #0969DA;border-radius:6px;height:36px;padding:0 8px}";

/** Gives a page the dark or light site style (call before any of our UI is placed: it moves fields). */
export async function siteTheme(page: Page, theme: "light" | "dark"): Promise<void> {
  await page.evaluate((css) => {
    const s = document.createElement("style");
    s.textContent = css;
    (document.head ?? document.documentElement).append(s);
  }, theme === "dark" ? DARK_CSS : LIGHT_CSS);
}
