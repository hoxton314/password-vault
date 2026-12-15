// The passkey bubble's host in the calling frame (isolated world; DC-7, TM-R27; internal development note "Other
// surfaces": "Save passkey?" / "Use passkey?" bubbles). The service worker asks for it with a one-time
// token (`passkey.bubbleShow`); this inserts an extension-origin iframe (passkey-bubble.html,
// web-accessible with use_dynamic_url) in a closed shadow root, fixed at the top right of this frame's
// viewport, posts the token into it (target origin = the extension's), and reports moves of the host
// so the bubble's arming clock starts again (P4A-1). The page never gets anything: not the token, not
// what the bubble shows (cross-origin), and the host's size never changes with the vault's contents.
//
// Where the bubble can't be shown, `showBubble` answers false and the worker opens the passkey window
// instead (measured cases, extension/README.md "Passkeys"):
// - no document element (nothing to attach to);
// - the document is hidden (`visibilityState`);
// - the frame's viewport is smaller than the bubble (a small delegated cross-origin iframe): the
//   bubble could never be fully visible, so it could never arm;
// - the host isn't laid out at the bubble's full size right after insertion (the page hides its root,
//   e.g. `html { display: none }`, or a zero-size document).
// A bubble whose iframe never checks in (blocked or not loaded) is replaced by the window after
// BUBBLE_CONNECT_MS (the worker's side).

import * as platform from "../platform/index.js";
import { BUBBLE_MOVED_MESSAGE, BUBBLE_PATH, BUBBLE_TOKEN_MESSAGE } from "../passkey/protocol.js";

import { BUBBLE_H, BUBBLE_W, bubbleRefusal, laidOut } from "../passkey/bubble-fit.js";
import { guardHost, lockHost, pageStyleOk, registerOwnUi, showOnTop, watchTopLayer } from "./in-page-guard.js";
import { cornerBox, cornerCss, frameBoxCss, rootZoom, visibleView } from "./in-page-style.js";

let current: { host: HTMLElement; stop: () => void } | null = null;

export function removeBubble(): void {
  const c = current;
  current = null;
  c?.stop();
  c?.host.remove();
}

/** Shows the bubble for `token`; false (nothing left in the page) when it can't be shown here. */
export function showBubble(token: string): boolean {
  removeBubble();
  const root = document.documentElement;
  // Measured as the save bubble (owner 2026-12-11): the part of the page on screen, without scrollbars
  // (DV3-4) and inside a pinch zoom; the host undoes a page's `html { zoom }`.
  const view = visibleView();
  if (bubbleRefusal({ hasRoot: root !== null, visibility: document.visibilityState, width: view.width, height: view.height }) !== null) return false;
  const box = cornerBox(BUBBLE_W, BUBBLE_H, view, BUBBLE_W);
  if (box === null) return false;
  const host = document.createElement("div");
  if (__PVAULT_DEV__) host.setAttribute("data-pvault-passkey-bubble", ""); // e2e marker (P4A-4)
  // Phase F0 (in-page-guard.ts): look locked with !important, in the top layer, watched.
  registerOwnUi(host);
  watchTopLayer();
  let placed = cornerCss(box, BUBBLE_H, rootZoom());
  lockHost(host, placed);
  const shadow = host.attachShadow({ mode: "closed" });
  const frame = document.createElement("iframe");
  frame.src = platform.extensionUrl(BUBBLE_PATH);
  frame.title = "Password Vault";
  // Board 14 E-InPage: raised, border_strong, e1 (in-page-style.ts); the size stays the host's.
  frame.style.cssText = `all:initial;display:block;width:100%;height:100%;${frameBoxCss()}color-scheme:normal;`;
  // As the save bar (save-capture.ts): the first `load` can be about:blank; the target origin is the
  // extension's (the loaded document's origin with use_dynamic_url), so no other document gets the
  // token, and the bubble takes only the first one.
  const target = `chrome-extension://${platform.extensionId()}`;
  let posts = 0;
  frame.addEventListener("load", () => {
    if (posts++ < 3) frame.contentWindow?.postMessage({ type: BUBBLE_TOKEN_MESSAGE, token }, target);
  });
  shadow.append(frame);
  root.append(host);
  const onTop = showOnTop(host);
  // In the top layer the host is drawn even under `html { display: none }`; a page that hides or fades
  // its root still gets the window (measured case above), as before F0.
  if (!laidOut(host.getBoundingClientRect()) || !pageStyleOk(host, onTop)) {
    host.remove();
    return false;
  }
  let stopped = false;
  // The page interfering with the host, <html>/<body> or the top layer restarts the arming clock (the
  // bubble's own IntersectionObserver v2 gate refuses clicks while it isn't seen).
  const unguard = guardHost(host, () => frame.contentWindow?.postMessage({ type: BUBBLE_MOVED_MESSAGE }, target), { onTop });
  current = {
    host,
    stop: () => {
      stopped = true;
      unguard();
    },
  };
  // P4A-1: any change of place, size or stacking restarts the bubble's arming clock.
  let last = "";
  const tick = (): void => {
    if (stopped || !host.isConnected) return;
    // Follow the on-screen corner (pinch zoom, a resize); its size stays fixed, so a view that got too
    // small leaves it where it was (partly hidden: its IntersectionObserver v2 gate then refuses clicks).
    const now = cornerBox(BUBBLE_W, BUBBLE_H, visibleView(), BUBBLE_W);
    const css = now === null ? placed : cornerCss(now, BUBBLE_H, rootZoom());
    if (css !== placed) {
      placed = css;
      for (const d of css.split(";")) {
        const i = d.indexOf(":");
        if (i > 0) host.style.setProperty(d.slice(0, i), d.slice(i + 1), "important");
      }
    }
    const r = host.getBoundingClientRect();
    const f = frame.getBoundingClientRect();
    const cs = getComputedStyle(host);
    const key =
      [r.x, r.y, r.width, r.height, f.x, f.y, f.width, f.height].map(Math.round).join(",") +
      `|${cs.opacity}|${cs.zIndex}|${cs.transform}|${cs.filter}|${cs.visibility}|${cs.clipPath}|${pageStyleOk(host, onTop)}`;
    if (last !== "" && key !== last) frame.contentWindow?.postMessage({ type: BUBBLE_MOVED_MESSAGE }, target);
    last = key;
    requestAnimationFrame(tick);
  };
  requestAnimationFrame(tick);
  return true;
}
