// Isolated-world passkey bridge (`passkey-content.js`, `document_start`, every https frame; PLAN §4
// "Passkeys (D5b)", TM-R26). Creates the MessageChannel to the MAIN-world shim (src/passkey/
// main-world.ts) and hands one port over in a data-less message to its own window; from then on it
// only listens on its port. Each request is validated, the frame's permissions policy is read here
// (the page can't patch the isolated world's `document`), and the request goes to the service worker,
// which takes the frame's URL and the tab's top URL from the browser, never from the message.
//
// The frame's ancestor origins (`location.ancestorOrigins`) are read here too, for the worker's
// cross-origin decision over the whole chain (review P4C-6); fenced frames go to the browser.
//
// Whatever goes wrong on the way (no worker, a refused message) becomes "native": the page then gets
// the browser's own WebAuthn. Whether that happens never depends on the vault (review P4C-1).
//
// On the vault server's own origin (`serverOrigin`) no port is handed over and nothing is asked: the
// page's WebAuthn is the browser's (lead, 2026-11-18; the shim doesn't wrap there either).
//
// While a request is open, the worker may ask this script to show the in-page bubble
// (`passkey.bubbleShow`, content/passkey-bubble.ts; DC-7); it is removed when the outcome arrives.

import * as platform from "../platform/index.js";
import {
  type Outcome,
  PORT_MARKER,
  type PasskeyOp,
  isFencedFrame,
  parseBubbleCommand,
  parseOutcome,
  parseShimAbort,
  parseShimRequest,
  policyAllows,
  readAncestorOrigins,
} from "../passkey/protocol.js";
import { BUILD } from "../shared/config.js";
import { isServerOrigin } from "../shared/server-origin.js";
import { parseReply } from "../shared/messages.js";
import { removeBubble, showBubble } from "./passkey-bubble.js";

async function ask(op: PasskeyOp, optionsJson: string): Promise<Outcome> {
  // Review P4C-6: a fenced frame has no WebAuthn, and a frame whose chain we can't read is the
  // browser's to answer.
  const ancestors = readAncestorOrigins(location);
  if (ancestors === null || isFencedFrame(window)) return { action: "native" };
  try {
    const r = parseReply(await platform.sendMessage({ type: "passkey.request", op, optionsJson, delegated: policyAllows(document, op), ancestors }));
    if (r?.ok) return parseOutcome(r.result) ?? { action: "native" };
  } catch {
    // The worker is gone or refused.
  }
  return { action: "native" };
}

function start(): void {
  const ch = new MessageChannel();
  const port = ch.port1;
  port.onmessage = (e: MessageEvent) => {
    const abort = parseShimAbort(e.data);
    if (abort) {
      void platform.sendMessage({ type: "passkey.abort" }).catch(() => undefined);
      return;
    }
    const req = parseShimRequest(e.data);
    if (!req) return;
    void ask(req.op, req.options).then((o) => {
      removeBubble();
      port.postMessage({ id: req.id, ...o });
    });
  };
  // The port only; the MAIN-world shim checks `event.source === window` and takes it.
  window.postMessage(PORT_MARKER, "*", [ch.port2]);
}

// The worker's bubble commands (only our own worker: no tab, no frame).
platform.onMessage((message, sender) => {
  if (sender.id !== platform.extensionId() || sender.tabId !== undefined) return undefined;
  const c = parseBubbleCommand(message);
  if (!c) return undefined;
  if (c.type === "passkey.bubbleClose") {
    removeBubble();
    return Promise.resolve(null);
  }
  return Promise.resolve({ shown: showBubble(c.token) });
});

if (!isServerOrigin(BUILD, location.origin)) start();
