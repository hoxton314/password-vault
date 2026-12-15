// The viewer bundle's rules (build.mjs runs them on the final bundle; scripts/bundle-checks.test.mjs
// checks that each still refuses what it should). Throws on the first broken rule.

// Trusted Types–safe and self-contained (api.md §1.10): no HTML sinks, no eval, nothing that points at
// another origin, no cookies from JS, no localStorage / Cache Storage / service worker (data-model §7:
// IndexedDB holds the device key and state; sessionStorage only the reason code of the last reload).
// The one absolute URL allowed is the SVG namespace (createElementNS: an XML name, never fetched).
// The wasm-bindgen glue's fallback `new URL("pvault_wasm_bg.wasm", import.meta.url)` is never used
// (the page passes the fetched, SRI-checked response) and is relative.
export const FORBIDDEN = [
  /\binnerHTML\b/, /\bouterHTML\b/, /insertAdjacentHTML/, /document\.write/, /\beval\(/, /new Function\(/, /\bFunction\(/,
  /https?:\/\//, /localStorage|document\.cookie|caches\.|serviceWorker|cookieStore/,
  /\bsetTimeout\(\s*["'`]/, /\bsetInterval\(\s*["'`]/, /srcdoc/, /createContextualFragment/, /DOMParser/,
  /window\.open\(/, /postMessage\(/,
  // No other way to load code or talk to the network than the page's own fetch (CSP connect-src /
  // script-src are the real gate; this keeps the bundle honest, review I3).
  // D72 (paste.md §3, §8.7): one WebSocket and one `blob:` download URL, counted below.
  /\bimport\(/, /new (Shared)?Worker\b/, /sendBeacon/, /\bEventSource\b/, /XMLHttpRequest/,
  // No absolute ws:// / wss:// URL: the one socket is built from the page's own host (below).
  /\bwss?:\/\/(?!\$\{location\.host\}\/v1\/ws`)/,
  /setAttribute\(\s*["'`](on|href|src|srcdoc|action|formaction)/i,
  // Classes only. CSP style-src 'self' blocks a style attribute but not CSSOM writes.
  /\.style\b/, /["'`]style["'`]/, /[{,]\s*style\s*:/, /cssText|adoptedStyleSheets|CSSStyleSheet|insertRule/,
  // The viewer never sends a bearer token (cookie session, api.md §1.5).
  /["'`]authorization["'`]\s*[,:]/i, /Bearer /,
  // Trusted Types stays enforced with no policy at all (api.md §1.10: no HTML sink is ever needed);
  // no unsafe HTML parsing; no legacy clipboard / editing command (review V3).
  /trustedTypes/, /createPolicy/, /setHTMLUnsafe/, /parseHTMLUnsafe/, /execCommand/,
];
/** Throws when the bundle (the page's code + the wasm-bindgen glue, as one text) breaks a rule. */
export function checkBundle(bundle) {
  // The bundle checked here is the final one: the page's code and the wasm-bindgen glue together.
  const jsText = bundle.replace(/(["'`])http:\/\/www\.w3\.org\/2000\/svg\1/g, '""');
  for (const re of FORBIDDEN) if (re.test(jsText)) throw new Error(`viewer bundle contains ${re}`);
  // D72 (paste.md §3, §8.7; orchestrator informed 2026-11-25): exactly one WebSocket (the paste socket
  // to the page's own host, `wss://` + location.host, connect-src 'self') and exactly one `blob:` URL
  // (the "Save as" download), which is revoked. Nothing else may open a socket or make an object URL.
  const count = (re) => (jsText.match(re) ?? []).length;
  if (count(/\bWebSocket\b/g) !== 1 || count(/new WebSocket\(`wss:\/\/\$\{location\.host\}\/v1\/ws`\)/g) !== 1) {
    throw new Error("viewer bundle: the only WebSocket is the paste socket to wss://<own host>/v1/ws");
  }
  if (count(/createObjectURL/g) !== 1 || count(/revokeObjectURL/g) !== 1) {
    throw new Error("viewer bundle: the only object URL is the paste download, and it is revoked");
  }
  // sessionStorage: only the end-reason helpers (setItem, getItem, removeItem of one key).
  const ss = jsText.match(/sessionStorage/g) ?? [];
  if (ss.length > 3) throw new Error("viewer bundle: sessionStorage used outside the end-reason helpers");
}
