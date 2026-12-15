// Content script (IIFE, all frames, document_idle).
//
// - finds login / OTP fields (detect.ts) now and on DOM changes, including in open shadow roots;
// - the fill feature (fill.ts): reports the frame's fields to the service worker (the frame URL comes
//   from the browser's sender data, never from us), shows the inline trigger and iframe (DC-7), and
//   executes `fill.apply` only from our own service worker, only if `location.origin` still equals the
//   origin the fill was matched for (DC-8), only into visible, uncovered fields (TM-R25).

import * as platform from "../platform/index.js";
import { FillFeature } from "./fill.js";
import { watchTopLayer } from "./in-page-guard.js";
import { onRotationMessage } from "./rotation.js";
import { initSave } from "./save-capture.js";

// F0: page top-layer openings are recorded from the start, so a fill right after one is refused
// (fill-visibility.ts RECENT_TOP_LAYER_MS) whichever surface started it.
watchTopLayer();
const fill = new FillFeature();
/** Open shadow roots already observed for late-rendered fields. */
const observedShadows = new WeakSet<ShadowRoot>();

async function scan(): Promise<void> {
  const shadows: ShadowRoot[] = [];
  // The e2e marker `pvaultLoginForms` is set by fill.ts after each decision (dev builds only, P4A-4).
  fill.onScan(shadows);
  for (const sr of shadows) {
    if (observedShadows.has(sr)) continue;
    observedShadows.add(sr);
    new MutationObserver(scheduleScan).observe(sr, { childList: true, subtree: true });
  }
}

// Throttled: at most one scan per 300 ms however busy the page's DOM is (a debounce alone would
// starve on pages that mutate continuously).
let timer: ReturnType<typeof setTimeout> | undefined;
function scheduleScan(): void {
  if (timer !== undefined) return;
  timer = setTimeout(() => {
    timer = undefined;
    void scan();
  }, 300);
}

platform.onMessage((message, sender) => {
  // Only our own service worker (no tab, no frame) may address us.
  if (sender.id !== platform.extensionId() || sender.tabId !== undefined) return undefined;
  // fill.apply (origin re-check, DC-8; visibility check, TM-R25), fill.announce, fill.closeInline.
  return fill.onMessage(message);
});

// Phase 6 rotation task (rotation.ts): only from our own service worker, like the fill messages.
platform.onMessage((message, sender) => {
  if (sender.id !== platform.extensionId() || sender.tabId !== undefined) return undefined;
  return onRotationMessage(message);
});

initSave();
void scan();
new MutationObserver(scheduleScan).observe(document.documentElement, {
  childList: true,
  subtree: true,
  attributes: true,
  attributeFilter: ["type", "style", "class", "hidden", "disabled", "readonly", "autocomplete"],
});
