// The popup's "Continue rotating <title>" entry (Phase 6, lead decision Q1): shown at the top of the
// home screen when the active tab has a rotation. Its click is the user gesture `sidePanel.open` needs,
// so the panel opens in the click's own task (platform/rotation.ts `openTabPanel`).

import * as platform from "../platform/index.js";
import * as rotationPlatform from "../platform/rotation.js";
import { request } from "../shared/client.js";
import { el } from "../shared/dom.js";
import { isObj, isStr } from "../shared/validate.js";

export function rotationEntry(): HTMLElement {
  const box = el("div", { class: "p-pad p-rot", attrs: { "data-testid": "rotation-entry" } });
  box.hidden = true;
  void (async () => {
    const [r, tab] = await Promise.all([request({ type: "rotation.panel" }), platform.activeTab().catch(() => undefined)]);
    if (!r.ok || !isObj(r.result) || tab === undefined) return;
    const cur = r.result["current"];
    if (!isObj(cur) || !isStr(cur["title"], 1024)) return;
    const tabId = tab.tabId;
    box.append(
      el("button", {
        class: "c-btn pri p-rot-btn",
        text: `Continue rotating ${cur["title"]}`,
        attrs: { type: "button", "data-testid": "continue-rotating" },
        on: {
          click: () => {
            void rotationPlatform
              .openTabPanel(tabId)
              .then(() => window.close())
              .catch(() => undefined);
          },
        },
      }),
    );
    box.hidden = false;
  })();
  return box;
}
