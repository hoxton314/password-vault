// Settings → Theme in the popup (data-model §2.9; no board slot: a plain row with the other
// preferences under the home list, "Signed in as" / the paired line). Three choices, Graphite,
// Signal and Kreatura, as the generator's segmented control. Choosing one shows it at once and saves it on the
// account (standalone: an ordinary commit; paired: the desktop app's `set_theme`); if that fails the
// popup goes back to the theme it had and says "Couldn't save the theme". Pure DOM, no storage writes:
// the worker caches the theme once it was saved, and every page follows that cache.

import * as platform from "../platform/index.js";
import { request } from "../shared/client.js";
import { STORAGE } from "../shared/constants.js";
import { el } from "../shared/dom.js";
import { THEMES, THEME_LABEL, type ThemeId, chooseTheme } from "../shared/theme.js";
import { applyTheme, cachedTheme } from "../theme/page.js";

export const THEME_SAVE_FAILED = "Couldn't save the theme";

export interface ThemeRowDeps {
  /** The theme the account has now (the cache). */
  readonly current: () => Promise<ThemeId>;
  /** Saves it on the account; false (or a rejection) = not saved. */
  readonly save: (t: ThemeId) => Promise<boolean>;
  /** Draws the popup in `t`. */
  readonly apply: (t: ThemeId) => void;
  /** Calls `fn` with the account theme whenever the worker updates the cache (e.g. after a `status`). */
  readonly follow: (fn: (t: ThemeId) => void) => void;
}


const DEFAULT_DEPS: ThemeRowDeps = {
  current: cachedTheme,
  save: async (t) => (await request({ type: "theme.set", theme: t })).ok,
  apply: (t) => applyTheme(t),
  follow: (fn) =>
    platform.onStorageChanged("local", (key) => {
      if (key === STORAGE.theme) void cachedTheme().then(fn);
    }),
};

/** The Theme row. */
export function themeRow(d: ThemeRowDeps = DEFAULT_DEPS): HTMLElement {
  const msg = el("p", { class: "c-hint dng p-meta-line", text: THEME_SAVE_FAILED, attrs: { role: "alert", "data-testid": "theme-error" } });
  msg.hidden = true;
  let shown: ThemeId | null = null;
  let busy = false;
  const buttons = new Map<ThemeId, HTMLButtonElement>();
  const show = (t: ThemeId): void => {
    shown = t;
    for (const [id, b] of buttons) b.setAttribute("aria-pressed", String(id === t));
  };
  for (const t of THEMES) {
    const b = el("button", {
      class: "p-seg-btn",
      text: THEME_LABEL[t],
      attrs: { type: "button", "aria-pressed": "false", "data-testid": `theme-${t}` },
      on: {
        click: () => {
          if (busy || shown === null || t === shown) return;
          busy = true;
          msg.hidden = true;
          const before = shown;
          show(t);
          void chooseTheme(before, t, d).then((r) => {
            busy = false;
            show(r.shown);
            msg.hidden = !r.failed;
          });
        },
      },
    });
    buttons.set(t, b);
  }
  void d.current().then((t) => {
    if (shown === null) show(t);
  });
  // The worker may learn a newer theme after the popup opened: follow it, except mid-save (the save's
  // own outcome decides then).
  d.follow((t) => {
    if (!busy) show(t);
  });
  return el(
    "div",
    { class: "p-theme", attrs: { "data-testid": "theme-row" } },
    el("span", { class: "c-hint p-meta-line", text: "Theme", attrs: { id: "theme-label" } }),
    el("div", { class: "p-seg", attrs: { role: "group", "aria-labelledby": "theme-label" } }, ...buttons.values()),
    msg,
  );
}
