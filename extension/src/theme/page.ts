// The account's UI theme on an extension page (data-model §2.9): <html data-theme="…"> selects the
// token set of static/c2/themes.css. Every page loads theme.js (boot.ts), which applies the cached
// value at once and follows later changes (the worker writes the cache after an unlock, a desktop
// `status` or a change in Settings), so the locked popup and the setup tab are drawn in the account's
// theme too. Content scripts never read storage: the worker passes them the theme (fill.ts).

import * as platform from "../platform/index.js";
import { STORAGE } from "../shared/constants.js";
import { type ThemeId, parseTheme } from "../shared/theme.js";

/** The extension origin's window.localStorage key of a synchronous copy of the cache (first paint). */
const MIRROR = "pv_theme";

/** Draws this page in `t` (one attribute on the root; only colour tokens change). */
export function applyTheme(t: ThemeId, root: HTMLElement = document.documentElement): void {
  root.setAttribute("data-theme", t);
}

/**
 * Before the first paint: the last theme a page of ours saw, from the extension origin's
 * window.localStorage (chrome.storage is asynchronous). Only a hint, parsed like any cached value;
 * chrome.storage.local stays the source and corrects it a moment later.
 */
export function applyMirroredTheme(): void {
  try {
    applyTheme(parseTheme(window.localStorage.getItem(MIRROR) ?? undefined));
  } catch {
    // Storage blocked (a partitioned frame): the async read below decides.
  }
}

function mirror(t: ThemeId): void {
  try {
    if (window.localStorage.getItem(MIRROR) !== t) window.localStorage.setItem(MIRROR, t);
  } catch {
    // best effort
  }
}

/** The cached account theme, parsed (anything stored that isn't a theme id is the default). */
export async function cachedTheme(): Promise<ThemeId> {
  try {
    return parseTheme(await platform.localStorage.get(STORAGE.theme));
  } catch {
    return parseTheme(undefined);
  }
}

/** Applies the cached theme now and again whenever the cache changes. */
export function followTheme(): void {
  const apply = (): void =>
    void cachedTheme().then((t) => {
      applyTheme(t);
      mirror(t);
    });
  platform.onStorageChanged("local", (key) => {
    if (key === STORAGE.theme) apply();
  });
  apply();
}
