// The account's UI theme (data-model §2.9 `vault_settings.theme`; design/themes.json): which of the three
// built-in token sets the extension draws with. Only colours change (static/c2/themes.css, selected by
// <html data-theme="…">), never layout or wording. Not a secret: the worker caches the last value it
// read from the vault (standalone: VaultSession.theme(); paired: the daemon's `status`) in
// chrome.storage.local, for screens shown before an unlock. Pure.

export type ThemeId = "graphite" | "signal" | "kreatura";

/** In the order the Settings choice shows them. */
export const THEMES: readonly ThemeId[] = ["graphite", "signal", "kreatura"];

export const DEFAULT_THEME: ThemeId = "graphite";

export const THEME_LABEL: Readonly<Record<ThemeId, string>> = { graphite: "Graphite", signal: "Signal", kreatura: "Kreatura" };

export function isThemeId(v: unknown): v is ThemeId {
  return v === "graphite" || v === "signal" || v === "kreatura";
}

/**
 * A stored or received theme value read the way pvault-wasm's `themeFromCache` reads it (and
 * pvault-core's `Theme::parse`): exactly "graphite", "signal" or "kreatura", anything else (missing, another type,
 * an unknown name, other case) is the default. Every cached value goes through this: it is untrusted.
 * Here in TS because the worker and the pages don't load the WASM; test/unit/theme.test.ts keeps the
 * two equal on the same vectors.
 */
export function parseTheme(v: unknown): ThemeId {
  return isThemeId(v) ? v : DEFAULT_THEME;
}

/**
 * The theme after a reply that may carry one: a missing value (`undefined` or `null`: the vault
 * doesn't know it yet, an older desktop app) keeps `current`; anything else is parsed. Once a theme is
 * known it never falls back to the default for a moment (owner report 2026-11-19).
 */
export function followTheme(current: ThemeId, v: unknown): ThemeId {
  return v === undefined || v === null ? current : parseTheme(v);
}

/**
 * Settings → Theme (popup): shows `next` at once, then saves it on the account; if saving fails
 * (rejects or says no) it shows `before` again. Resolves with what is shown now and whether to say
 * "Couldn't save the theme".
 */
export async function chooseTheme(
  before: ThemeId,
  next: ThemeId,
  d: { readonly apply: (t: ThemeId) => void; readonly save: (t: ThemeId) => Promise<boolean> },
): Promise<{ readonly shown: ThemeId; readonly failed: boolean }> {
  if (next === before) return { shown: before, failed: false };
  d.apply(next);
  let ok = false;
  try {
    ok = await d.save(next);
  } catch {
    ok = false;
  }
  if (ok) return { shown: next, failed: false };
  d.apply(before);
  return { shown: before, failed: true };
}
