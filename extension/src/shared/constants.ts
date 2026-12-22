// Constants shared by the service worker, the offscreen document and the pages.

// Replaced by esbuild `define` (build.mjs); undefined outside a build.
declare const __PVAULT_NATIVE_HOST__: string | undefined;

/** Native-messaging host name (crates/pvault-nm-host, TM-R47): the deployment profile's app id
 *  (`PVAULT_APP_ID`), set by build.mjs; the placeholder outside a build (unit tests). */
export const NATIVE_HOST: string = typeof __PVAULT_NATIVE_HOST__ === "string" ? __PVAULT_NATIVE_HOST__ : "org.example.pvault";
/** Native-messaging protocol version we speak (pvault-nm-host lib.rs "Protocol (version 1)"). */
export const NATIVE_PROTOCOL = 1;

/** D22: lock after 15 min idle. */
export const IDLE_LOCK_SECONDS = 15 * 60;
/** D22: clipboard cleared after 30 s. */
export const CLIPBOARD_CLEAR_MS = 30_000;

/** Packaged paths. */
export const PATHS = {
  offscreen: "offscreen.html",
  popup: "popup.html",
  setup: "pages/setup.html",
  inline: "inline.html",
  wasmModule: "wasm/pvault_wasm.js",
} as const;

/** Runtime port names. */
export const PORTS = {
  /** offscreen document → service worker (the vault RPC channel). */
  offscreen: "pvault-offscreen",
  /** inline suggestion iframe → service worker (DC-7: context only over this port). */
  inline: "pvault-inline",
} as const;

/** Request header the transport adds so the service worker can match a response's `ip` (api.md §2). */
export const REQUEST_NONCE_HEADER = "pvault-req-nonce";

/** storage keys. `session` area: no secrets, only UI state (crypto §11, DC-23). */
export const STORAGE = {
  /** session: SessionMirror. */
  session: "pv_session",
  /** local: the persisted device (wrapped DeviceState blob, base64; data-model §7). */
  device: "pv_device",
  /** local: an alert to show in the popup (e.g. server IP mismatch); survives the lock. */
  alert: "pv_alert",
  /** local: the last unlock said `reenrol_required`; the setup tab may enrol again (P4B-1). */
  reenrol: "pv_reenrol",
  /** local: D65 pairing `{pairingId, daemonKey, label}` (ids/public key only; key E is in IndexedDB). */
  pairing: "pv_pairing",
  /** local: D65B-3, the owner locked but the desktop app didn't confirm: stay locked until "Unlock in the desktop app". */
  pairedLockLatch: "pv_paired_lock_latch",
  /**
   * local: the account's UI theme as last read from the vault (data-model §2.9), not a secret; read
   * back through `parseTheme` (src/shared/theme.ts) by the pages before an unlock and in-page.
   */
  theme: "pv_theme",
  /** session: D72, a counter the worker bumps when the paste list changed (an open popup lists again). */
  pasteSeq: "pv_paste_seq",
  /** session: D72, the popup tab to open on ("paste" after a notification's Open). UI state only. */
  popupTab: "pv_popup_tab",
  /** Sites of logins submitted while locked (form-fill.md §13.1): origins only, storage.session (RAM). */
  missed: "pv_missed",
  /** local: D72 per-device paste settings (paste.md §9; non-secret, src/shared/paste.ts). */
  pasteSettings: "pv_paste_settings",
} as const;

/** Alarm names. */
export const ALARMS = {
  nativeReconnect: "pv_native_reconnect",
  /** D65 paired session reconnect. */
  nativeSession: "pv_native_session",
  clipboardClear: "pv_clipboard_clear",
} as const;

/** Offscreen document justification shown by the browser. */
export const OFFSCREEN_JUSTIFICATION =
  "Holds the unlocked vault (WebAssembly) while the browser runs, and writes and clears the clipboard.";
