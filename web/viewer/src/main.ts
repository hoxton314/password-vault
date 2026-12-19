// The web viewer (`/`, Phase 5, D38: quick lookup, read and copy; D43: master password + YubiKey at
// every sign-in). Design boards 15.2 S-Web (1440) / S-Web-Phone (390), one responsive page.
//
// - Sign-in: the first one on a browser profile is an enrolment as a `web` device (api.md §4.4: the
//   device fingerprint is shown before the touch); later ones use the `login` ceremony (§4.3). The
//   master password is read once into a Uint8Array and the input cleared (crypto §11); WASM zeroes
//   it. Keys, verified vaults and decrypted details stay in WASM; JS gets a value only to show or copy.
// - Read only for items: no edit, create or delete anywhere (D38). The only item-side writes the page
//   can make are ending its own session (lock / sign out) and revoking its own device ("Forget this
//   browser", §4.10). The Paste page (paste.ts, D72 P6) reads and writes pastes and the paste-root
//   grant only (api.md §18.1).
// - Lock = reload (crypto §11): idle 15 min (D22, owner 2026-11-18), the 12 h end of a web session
//   (§4.7), or any session error. Why it reloaded is carried in sessionStorage as a reason code only.
// - CSP of api.md §1.10: no inline script or style, Trusted Types (no HTML sink: DOM is built with
//   createElement + textContent), styled with classes only, nothing from another origin.

import init, { cleanDisplayText, compiledPolicyJson, type DeviceKey, parseWsMessage, WebEnrolment, WebLogin, type WebSession } from "pvault-wasm-glue";
import * as device from "./device.js";
import {
  assertionToJSON,
  type AssertionLike,
  CLIPBOARD_CLEAR_MS,
  clipboardStep,
  codeOf,
  type CopyRecord,
  deviceName,
  type EndReason,
  endReasonText,
  errorText,
  type FieldView,
  groupCode,
  hueOf,
  cachedIcon,
  dprQuery,
  iconSide,
  paintIcon,
  type PaintDeps,
  IDLE_LIMIT_MS,
  idleMinutesLeft,
  INITIAL_VIEW,
  itemSubline,
  type ItemView,
  listHead,
  type ListRow,
  MASK,
  NEWER_VERSION_TEXT,
  parseCeremony,
  parseEndReason,
  parseItem,
  parseList,
  parseTotp,
  RECOVERY_TEXT,
  recoveryPending,
  reduceView,
  REENROL_TEXT,
  requestOptionsFromJSON,
  rowSubline,
  searchPlaceholder,
  sessionThemeOf,
  sessionVerdict,
  statusLine,
  themeId,
  themeNote,
  type ThemeId,
  tileLetter,
  type ViewAction,
  type ViewState,
  webauthnErrorText,
  type CeremonyInfo,
} from "./logic.js";
import {
  type ActionView,
  allowsKeyless,
  APPROVAL_POLL_MS,
  type Approval,
  approvalStep,
  bodyText,
  CHECK_ADDRESS_THERE,
  leadText,
  mmss,
  noticeBody,
  noticeLead,
  type NoticeView,
  parseActions,
  parseApproval,
  parseNotices,
  TYPE_CODE_HERE,
} from "./keyless.js";
import { codeClearMs, codesHead, copiedNote, filterOtp, listStale, type OtpRow, otpSubline, parseOtpList, parsePasskeys, passkeyDates, passkeyName, passkeySubline, secondsLeft } from "./codes.js";
import { PasteController } from "./paste.js";
import { parseSettings } from "./paste-logic.js";
import { allowSelfRevoke, keepalive, send } from "./transport.js";

declare const __PVAULT_CLIENT__: string;
declare const __WASM_PATH__: string;
declare const __WASM_SRI__: string;

/** api.md §1.4: `Pvault-Client: web/<workspace version>`. */
const CLIENT = __PVAULT_CLIENT__;
/** sessionStorage key of the end reason (a code from `EndReason`, nothing else). */
const REASON_KEY = "pvault-viewer-ended";
const IDLE_MINUTES = IDLE_LIMIT_MS / 60_000;
/** TM-R7, on the sign-in screen. */
const TRUST_TEXT = "This page runs whatever code your server sends it. The desktop app and the browser extension don't depend on that.";
const FRESH_EVERY_MS = 60_000;
/** Choice made, owner to confirm: the viewer re-syncs every 5 minutes while signed in. */
const SYNC_EVERY_MS = 5 * 60_000;
/** A `{"t":"vault"}` nudge syncs after this quiet time (paste.md §3: debounced 2 s). */
const VAULT_NUDGE_MS = 2_000;

const app = document.getElementById("app") as HTMLElement;
const statusEl = document.getElementById("status") as HTMLElement;
const signOutBtn = document.getElementById("signout") as HTMLButtonElement;

// ---- DOM helpers (textContent only) -------------------------------------------------------------

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls !== undefined) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function button(text: string, cls: string, onClick: () => void): HTMLButtonElement {
  const b = el("button", cls, text);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

const SVG = "http://www.w3.org/2000/svg";
type Shape = readonly [tag: "path" | "rect" | "circle", attrs: Readonly<Record<string, string>>];

function svg(cls: string, viewBox: string, shapes: readonly Shape[], extra: Readonly<Record<string, string>> = {}): SVGSVGElement {
  const s = document.createElementNS(SVG, "svg");
  s.setAttribute("class", cls);
  s.setAttribute("viewBox", viewBox);
  s.setAttribute("aria-hidden", "true");
  s.setAttribute("focusable", "false");
  for (const [k, v] of Object.entries(extra)) s.setAttribute(k, v);
  for (const [tag, attrs] of shapes) {
    const e = document.createElementNS(SVG, tag);
    for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
    s.append(e);
  }
  return s;
}

const ICONS = {
  danger: (): SVGSVGElement =>
    svg("msg-icon", "0 0 16 16", [
      ["rect", { x: "1", y: "1", width: "14", height: "14", rx: "2", class: "ic-danger" }],
      ["path", { d: "M5.5 5.5 10.5 10.5M10.5 5.5 5.5 10.5", class: "ic-danger-mark", "stroke-width": "1.8" }],
    ]),
  attention: (): SVGSVGElement => svg("msg-icon", "0 0 16 16", [["path", { d: "M8 1.5 15.5 14.5H.5Z", class: "ic-attention" }]]),
  safe: (): SVGSVGElement =>
    svg("msg-icon", "0 0 16 16", [
      ["circle", { cx: "8", cy: "8", r: "7", class: "ic-safe" }],
      ["path", { d: "M4.8 8.2 7 10.4 11.2 6", class: "ic-safe-mark", "stroke-width": "1.8" }],
    ]),
  spinner: (): SVGSVGElement =>
    svg("spinner", "0 0 16 16", [
      ["circle", { cx: "8", cy: "8", r: "6", class: "ic-muted-line", "stroke-opacity": "0.3", "stroke-width": "2" }],
      ["path", { d: "M8 2a6 6 0 0 1 6 6", class: "ic-muted-line", "stroke-width": "2", "stroke-linecap": "round" }],
    ]),
  dot: (): SVGSVGElement => svg("dot", "0 0 10 10", [["circle", { cx: "5", cy: "5", r: "5", class: "ic-safe" }]]),
  search: (): SVGSVGElement =>
    svg("search-icon", "0 0 20 20", [["path", { d: "M8.75 14.5a5.75 5.75 0 1 0 0-11.5 5.75 5.75 0 0 0 0 11.5ZM13 13l4.25 4.25" }]], {
      fill: "none",
      "stroke-width": "1.7",
      "stroke-linecap": "round",
    }),
  key: (): SVGSVGElement =>
    svg("passkey-icon", "0 0 20 20", [["path", { d: "M7 12.5a4.5 4.5 0 1 1 3.9-2.25L17 16.25V18h-2.5v-1.5H13V15l-2.75-2.75A4.5 4.5 0 0 1 7 12.5ZM5.75 8.25h.01" }]], {
      fill: "none",
      "stroke-width": "1.6",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
  pencil: (): SVGSVGElement =>
    svg("manage-icon", "0 0 20 20", [["path", { d: "M12.75 3.75l3.5 3.5L7.5 16H4v-3.5Z" }]], {
      fill: "none",
      "stroke-width": "1.6",
      "stroke-linecap": "round",
      "stroke-linejoin": "round",
    }),
};

type Tone = "danger" | "attention" | "safe" | "progress";

/** A message box; `strong` (optional) is the bold first sentence, as the board's expired banner. */
function message(tone: Tone, text: string, strong?: string): HTMLElement {
  const p = el("div", `msg msg-${tone}`);
  p.setAttribute("role", tone === "danger" || tone === "attention" ? "alert" : "status");
  const icon = tone === "progress" ? ICONS.spinner() : ICONS[tone]();
  const t = el("span", "msg-text");
  if (strong !== undefined) t.append(el("b", undefined, strong), " ");
  t.append(text);
  p.append(icon, t);
  return p;
}

// ---- small async helpers ---------------------------------------------------------------------------

/** Waits at most `ms` for `p` (lock / sign-out must not hang the reload). */
function within(p: Promise<unknown>, ms: number): Promise<void> {
  return new Promise((resolve) => {
    const t = setTimeout(resolve, ms);
    p.then(
      () => {
        clearTimeout(t);
        resolve();
      },
      () => {
        clearTimeout(t);
        resolve();
      },
    );
  });
}

/** Lets the browser paint (the progress line) before a synchronous Argon2id call. */
function paint(): Promise<void> {
  return new Promise((r) => requestAnimationFrame(() => setTimeout(r, 0)));
}

function setReason(r: EndReason): void {
  try {
    sessionStorage.setItem(REASON_KEY, r);
  } catch {
    // Storage refused: the sign-in shows no banner; nothing else depends on it.
  }
}

function takeReason(): EndReason | null {
  try {
    const r = parseEndReason(sessionStorage.getItem(REASON_KEY));
    sessionStorage.removeItem(REASON_KEY);
    return r;
  } catch {
    return null;
  }
}

/** The master password, read once (crypto §11): UTF-8 bytes for WASM, the input cleared at once. */
function takeMp(input: HTMLInputElement): Uint8Array {
  const mp = new TextEncoder().encode(input.value);
  input.value = "";
  return mp;
}

// ---- WebAuthn ------------------------------------------------------------------------------------

type PKCStatic = typeof PublicKeyCredential & {
  parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
};

/** The YubiKey assertion for `c` (`userVerification`, `hints` … as the server sent them), as JSON. */
async function touchKey(c: CeremonyInfo): Promise<string> {
  const PKC = window.PublicKeyCredential as PKCStatic | undefined;
  if (PKC === undefined || navigator.credentials === undefined) throw new DOMException("no WebAuthn", "NotSupportedError");
  const publicKey = typeof PKC.parseRequestOptionsFromJSON === "function" ? PKC.parseRequestOptionsFromJSON(c.options) : requestOptionsFromJSON(c.options);
  const cred = await navigator.credentials.get({ publicKey });
  if (cred === null) throw new DOMException("no credential", "NotAllowedError");
  const pkc = cred as PublicKeyCredential & { toJSON?: () => unknown };
  const json = typeof pkc.toJSON === "function" ? pkc.toJSON() : assertionToJSON(pkc as unknown as AssertionLike);
  return JSON.stringify(json);
}

// ---- sign-in -------------------------------------------------------------------------------------

interface Stored {
  readonly state: device.StoredState | null;
  readonly key: DeviceKey | null;
}

/**
 * The enrolment or sign-in between `begin` and `finish`: it holds the AuthKey and KEK in WASM. Every
 * way of leaving it (Start over, a new sign-in screen, an error, the ceremony's expiry, leaving the
 * page) cancels it, so the keys don't outlive the step (review W3).
 */
let pending: { readonly ceremony: WebLogin | WebEnrolment; readonly timer: number } | null = null;

function holdCeremony(ceremony: WebLogin | WebEnrolment, c: { readonly expiresAt: number }): void {
  abandonCeremony();
  // At `expires_at` the server refuses it anyway (and `finish` does too): drop the keys then.
  const timer = window.setTimeout(() => {
    if (pending?.ceremony === ceremony) abandonCeremony();
  }, Math.max(0, Math.min(c.expiresAt - Date.now(), 2 ** 31 - 1)));
  pending = { ceremony, timer };
}

/** Drops the pending ceremony's keys now (`cancel()`, then `free()`). */
function abandonCeremony(): void {
  const p = pending;
  pending = null;
  if (p === null) return;
  clearTimeout(p.timer);
  try {
    p.ceremony.cancel();
    p.ceremony.free();
  } catch {
    // Already freed.
  }
}

/** `finish` took the ceremony's keys (or failed): it is no longer pending. */
function releaseCeremony(ceremony: WebLogin | WebEnrolment): void {
  if (pending?.ceremony !== ceremony) return;
  clearTimeout(pending.timer);
  pending = null;
}

async function loadStored(): Promise<Stored> {
  const [state, key] = await Promise.all([device.loadState(), device.activeKey()]);
  return { state, key };
}

interface SignInOpts {
  readonly reason?: EndReason | null;
  readonly note?: HTMLElement;
  /** `reenrol_required`: the next submit enrols again, carrying the stored state over. */
  readonly reenrol?: boolean;
}

function intro(eyebrow: string, title: string, lead?: string): HTMLElement {
  const box = el("div", "intro");
  box.append(el("span", "eyebrow", eyebrow), el("h1", undefined, title));
  if (lead !== undefined) box.append(el("p", "lead", lead));
  return box;
}

function signedOutHeader(): void {
  statusEl.hidden = true;
  signOutBtn.hidden = true;
}

function showSignIn(stored: Stored, opts: SignInOpts = {}): void {
  abandonCeremony();
  signedOutHeader();
  const main = el("main", "signin");
  const col = el("div", "col");
  // A build that allows keyless accounts (install-policy §1): the account may sign in with an
  // approval from a signed-in device instead of a security key (crypto §26.4), every time as well.
  const keyless = allowsKeyless(compiledPolicyJson());
  const head = intro(
    "web viewer · look up and copy",
    "Sign in",
    keyless
      ? "Your security key, or an approval on a device that is already signed in, is asked every time here, even on a browser you've used before."
      : "Your security key is asked every time here, even on a browser you've used before.",
  );
  // TM-R7: the sign-in screen says that this page trusts the server's code (review V7 wording).
  head.append(el("p", "trust", TRUST_TEXT));
  col.append(head);

  const form = el("form", "form");
  form.noValidate = true;
  const uLabel = el("label", "label", "Username");
  uLabel.htmlFor = "wu";
  const user = el("input", "input");
  user.id = "wu";
  user.name = "username";
  user.autocomplete = "username";
  user.autocapitalize = "none";
  user.spellcheck = false;
  if (stored.state !== null) {
    // The device state belongs to one account: its username, read-only (choice made, owner to confirm).
    user.value = stored.state.username;
    user.readOnly = true;
  }
  const uBox = el("div", "fieldbox");
  uBox.append(uLabel, user);

  const pLabel = el("label", "label", "Master password");
  pLabel.htmlFor = "wp";
  const mp = el("input", "input input-mp");
  mp.id = "wp";
  mp.type = "password";
  mp.name = "password";
  mp.autocomplete = "current-password";
  mp.spellcheck = false;
  const pBox = el("div", "fieldbox");
  pBox.append(pLabel, mp);

  const go = el("button", "btn btn-primary", keyless ? "Continue" : "Continue with security key");
  go.type = "submit";
  form.append(uBox, pBox, go);
  col.append(form);

  const out = el("div", "out");
  out.setAttribute("aria-live", "polite");
  if (opts.reenrol === true) out.append(message("attention", REENROL_TEXT));
  if (opts.note !== undefined) out.append(opts.note);
  if (opts.reason) {
    const r = endReasonText(opts.reason, IDLE_MINUTES);
    out.append(message(r.tone, r.rest, r.strong));
  }
  col.append(out);
  main.append(col);
  app.replaceChildren(main);

  form.addEventListener("submit", (ev) => {
    ev.preventDefault();
    const username = user.value.trim();
    if (stored.state === null && username === "") {
      out.replaceChildren(message("attention", "Enter your username."));
      user.focus();
      return;
    }
    if (mp.value === "") {
      out.replaceChildren(message("attention", "Enter your master password."));
      mp.focus();
      return;
    }
    const secret = takeMp(mp);
    for (const x of [user, mp, go]) x.disabled = true;
    void signIn(stored, username, secret, opts.reenrol === true, out);
  });
  (stored.state === null ? user : mp).focus();
}

function failSignIn(stored: Stored, code: string): void {
  const e = errorText(code);
  if (e.action === "reenrol") {
    showSignIn(stored, { reenrol: true });
    return;
  }
  const tone: Tone = e.action === "native" || e.action === "verify" ? "danger" : "attention";
  showSignIn(stored, { note: message(tone, e.text), reenrol: false });
}

async function signIn(stored: Stored, username: string, mp: Uint8Array, reenrol: boolean, out: HTMLElement): Promise<void> {
  out.replaceChildren(message("progress", "Checking your master password…"));
  await paint();
  const enrolNow = reenrol || stored.state === null || stored.key === null;
  if (!enrolNow && stored.state !== null && stored.key !== null) {
    let login: WebLogin;
    try {
      login = await WebLogin.begin(send, CLIENT, stored.state.state, mp, stored.key);
    } catch (e) {
      failSignIn(stored, codeOf(e));
      return;
    } finally {
      mp.fill(0);
    }
    // Keyless account (crypto §26.4): an approval at every sign-in instead of the YubiKey.
    const aj = login.approvalJson();
    if (aj !== undefined) {
      const a = parseApproval(aj);
      if (a === null) {
        login.cancel();
        login.free();
        failSignIn(stored, "protocol");
        return;
      }
      holdCeremony(login, a);
      approvalWait(
        stored,
        a,
        out,
        "login",
        () => login.approvalState(),
        () => {
          releaseCeremony(login);
          return login.finishApproved().finally(() => login.free());
        },
        (s) => device.saveState(s.username(), s.deviceState()),
        () => undefined,
      );
      return;
    }
    const c = parseCeremony(login.ceremonyJson());
    if (c === null) {
      login.cancel();
      login.free();
      failSignIn(stored, "protocol");
      return;
    }
    holdCeremony(login, c);
    touchStep(
      stored,
      c,
      out,
      null,
      (cred) => {
        releaseCeremony(login);
        return login.finish(cred).finally(() => login.free());
      },
      (s) => device.saveState(s.username(), s.deviceState()),
      () => undefined,
    );
    return;
  }
  // Enrolment: a fresh pending key; the stored state carries over when setting this browser up again.
  let key: DeviceKey;
  let pendingKey: device.StoredKey;
  try {
    ({ key, stored: pendingKey } = await device.freshKey());
  } catch {
    mp.fill(0);
    failSignIn(stored, "storage");
    return;
  }
  // Setting this browser up again (reenrol_required, or the key is gone but the state is here): the
  // stored state carries over (remembered KDF record, account, high-water marks).
  const previous = (reenrol || stored.key === null) && stored.state !== null ? stored.state.state : null;
  const name = deviceName((navigator as Navigator & { userAgentData?: { brands?: { brand: string }[]; platform?: string } }).userAgentData, navigator.userAgent);
  let enrol: WebEnrolment;
  try {
    enrol = await WebEnrolment.begin(send, CLIENT, stored.state?.username ?? username, mp, name, previous, key);
  } catch (e) {
    void device.discardPending(pendingKey).catch(() => undefined);
    failSignIn(stored, codeOf(e));
    return;
  } finally {
    mp.fill(0);
  }
  // The state first, then exactly the key this enrolment registered (review L1/L2).
  const persistEnrolled = async (s: WebSession): Promise<void> => {
    await device.saveState(s.username(), s.deviceState());
    await device.commitKey(pendingKey);
  };
  // Keyless account (crypto §26.4): another device approves this browser with the code shown here.
  const aj = enrol.approvalJson();
  if (aj !== undefined) {
    const a = parseApproval(aj);
    if (a === null) {
      enrol.cancel();
      enrol.free();
      void device.discardPending(pendingKey).catch(() => undefined);
      failSignIn(stored, "protocol");
      return;
    }
    holdCeremony(enrol, a);
    approvalWait(
      stored,
      a,
      out,
      "enrol",
      () => enrol.approvalState(),
      () => {
        releaseCeremony(enrol);
        return enrol.finishApproved().finally(() => enrol.free());
      },
      persistEnrolled,
      () => void device.discardPending(pendingKey).catch(() => undefined),
    );
    return;
  }
  const c = parseCeremony(enrol.ceremonyJson());
  if (c === null) {
    enrol.cancel();
    enrol.free();
    void device.discardPending(pendingKey).catch(() => undefined);
    failSignIn(stored, "protocol");
    return;
  }
  holdCeremony(enrol, c);
  touchStep(
    stored,
    c,
    out,
    enrol.fingerprint(),
    (cred) => {
      releaseCeremony(enrol);
      return enrol.finish(cred).finally(() => enrol.free());
    },
    persistEnrolled,
    () => void device.discardPending(pendingKey).catch(() => undefined),
  );
}

/**
 * Keyless account (crypto §26.4, IP-8): the approval step. The code is shown here only; the owner
 * types it on a device that is already signed in (this page never approves anything). Polls the
 * approval every 2 s while the step is pending; approved → finish (the sign-in is checked again) and
 * start the session; denied / expired / used → back to the form with the reason. Start over abandons
 * it (the keys are dropped at once).
 */
function approvalWait(
  stored: Stored,
  a: Approval,
  out: HTMLElement,
  kind: "login" | "enrol",
  state: () => Promise<string>,
  finish: () => Promise<WebSession>,
  persist: (s: WebSession) => Promise<void>,
  discard: () => void,
): void {
  const held = pending;
  const still = (): boolean => held !== null && pending === held;
  const left = el("span", "approval-left");
  left.setAttribute("role", "timer");
  const code = el("div", "approval-code");
  code.setAttribute("aria-label", `Approval code ${a.code.replace("-", "").split("").join(" ")}`);
  const [g1, g2] = a.code.split("-") as [string, string];
  code.append(el("span", undefined, g1), el("span", undefined, g2));
  const box = el("div", "approval");
  box.append(el("p", "label", TYPE_CODE_HERE), code, left);
  const restart = button("Start over", "btn", () => {
    abandonCeremony();
    discard();
    showSignIn(stored);
  });
  const row = el("div", "actions");
  row.append(restart);
  const parts: HTMLElement[] = [
    message(
      "attention",
      kind === "login"
        ? "This account has no security keys: a device that is already signed in approves every sign-in here."
        : "This account has no security keys: a device that is already signed in approves this browser.",
      "Approve on another device.",
    ),
    box,
    // crypto §26.4 (IP-9 L5): the fingerprint the server returned with this approval, at every
    // sign-in as at enrolment, so the owner can compare it with the approving device's screen.
    fingerprintBox(a.fingerprint),
    el("p", "hint", "The other device shows this fingerprint next to the request: check that they match."),
    el("p", "hint", CHECK_ADDRESS_THERE),
  ];
  parts.push(el("p", "hint", "Nobody from Password Vault will ever ask you for this code."), row);
  out.replaceChildren(...parts);
  restart.focus();
  const countdown = (): void => {
    const sLeft = (a.expiresAt - Date.now()) / 1000;
    left.textContent = sLeft > 0 ? `Expires in ${mmss(sLeft)}` : "No longer valid";
  };
  countdown();
  let finishing = false;
  let ended = false;
  const end = async (codeText: string): Promise<void> => {
    if (ended) return;
    ended = true;
    clearInterval(timer);
    abandonCeremony();
    discard();
    failSignIn(await loadStored().catch(() => stored), codeText);
  };
  const poll = async (): Promise<void> => {
    if (!still()) return;
    let st: string;
    try {
      st = await state();
    } catch (e) {
      if (!still()) return;
      // A network hiccup: keep polling until the code expires.
      if (codeOf(e) === "transport" && Date.now() < a.expiresAt) {
        window.setTimeout(() => void poll(), APPROVAL_POLL_MS);
        return;
      }
      await end(codeOf(e));
      return;
    }
    if (!still()) return;
    const step = approvalStep(st, Date.now(), a.expiresAt);
    if (step.next === "wait") {
      window.setTimeout(() => void poll(), APPROVAL_POLL_MS);
      return;
    }
    if (step.next === "end") {
      await end(step.code);
      return;
    }
    finishing = true;
    clearInterval(timer);
    out.replaceChildren(message("progress", "Approved. Signing in…"));
    let s: WebSession;
    try {
      s = await finish();
    } catch (e) {
      discard();
      failSignIn(await loadStored().catch(() => stored), codeOf(e));
      return;
    }
    try {
      await persist(s);
    } catch {
      await within(s.lock(), 3000);
      discard();
      failSignIn(await loadStored().catch(() => stored), "storage");
      return;
    }
    await startSession(s);
  };
  // The countdown; at the expiry the held step drops its keys (holdCeremony): say why and go back.
  const timer = window.setInterval(() => {
    if (finishing || ended) {
      clearInterval(timer);
      return;
    }
    countdown();
    if (!still()) {
      clearInterval(timer);
      if (Date.now() >= a.expiresAt) void end("approval_expired");
    }
  }, 1_000);
  window.setTimeout(() => void poll(), APPROVAL_POLL_MS);
}

/**
 * The YubiKey step. A first enrolment (or setting this browser up again) shows the device fingerprint
 * first (api.md §4.4) and waits for a tap; a sign-in asks for the key at once. A cancelled prompt can
 * be tried again with the same ceremony; anything after the touch starts over.
 */
function touchStep(
  stored: Stored,
  c: CeremonyInfo,
  out: HTMLElement,
  fingerprint: string | null,
  finish: (cred: string) => Promise<WebSession>,
  persist: (s: WebSession) => Promise<void>,
  discard: () => void,
): void {
  const ask = async (): Promise<void> => {
    if (pending === null) {
      // The ceremony expired (its keys are gone): start again.
      discard();
      failSignIn(await loadStored().catch(() => stored), "ceremony_expired");
      return;
    }
    out.replaceChildren(message("progress", "Waiting for your security key…"));
    let cred: string;
    try {
      cred = await touchKey(c);
    } catch (e) {
      const name = e instanceof DOMException ? e.name : "";
      const retry = button("Try again", "btn btn-primary", () => void ask());
      const restart = button("Start over", "btn", () => {
        abandonCeremony();
        discard();
        showSignIn(stored);
      });
      const row = el("div", "actions");
      row.append(retry, restart);
      out.replaceChildren(message("attention", webauthnErrorText(name)), row);
      if (fingerprint !== null) out.prepend(fingerprintBox(fingerprint));
      retry.focus();
      return;
    }
    if (pending === null) {
      // The ceremony expired (or was abandoned) while the key prompt was open.
      discard();
      failSignIn(await loadStored().catch(() => stored), "ceremony_expired");
      return;
    }
    out.replaceChildren(message("progress", "Signing in…"));
    let s: WebSession;
    try {
      s = await finish(cred);
    } catch (e) {
      discard();
      failSignIn(await loadStored().catch(() => stored), codeOf(e));
      return;
    }
    try {
      await persist(s);
    } catch {
      // Signed in, but this browser couldn't keep its state: end that session now (review L2).
      await within(s.lock(), 3000);
      discard();
      failSignIn(await loadStored().catch(() => stored), "storage");
      return;
    }
    await startSession(s);
  };
  if (fingerprint === null) {
    void ask();
    return;
  }
  const go = button("Touch your security key", "btn btn-primary", () => void ask());
  out.replaceChildren(
    fingerprintBox(fingerprint),
    el("p", "hint", "This browser is set up as a new device of your account. You'll get a “New device enrolled” notification."),
    go,
  );
  go.focus();
}

function fingerprintBox(fp: string): HTMLElement {
  const dl = el("dl", "facts");
  const r = el("div", "fact fact-fp");
  r.append(el("dt", undefined, "This browser's device fingerprint"), el("dd", "fp", fp));
  dl.append(r);
  return dl;
}

// ---- the signed-in viewer ------------------------------------------------------------------------

type Tab = "items" | "codes" | "paste";

interface Live {
  readonly session: WebSession;
  readonly absoluteExpiresAt: number;
  lastActivity: number;
  view: ViewState;
  recovery: boolean;
  /** Keyless mode (api.md §19.2): the open delayed actions, shown as read-only banners. */
  actions: ActionView[];
  /** Ended actions worth a notice (D89, IP-9 L7; the core picks them). */
  notices: NoticeView[];
  timers: number[];
  ending: boolean;
  /** Counts copies, so a slow digest of an older copy can't replace a newer record. */
  copyId: number;
  /**
   * The newest copy (its SHA-256, never the value, review I1, and its time), kept until the page
   * clears it or knows the clipboard holds something else (review V1).
   */
  copied: CopyRecord | null;
  /** The running server calls (ensureFresh, sync): a lock waits for them, so session/end goes out. */
  inflight: Set<Promise<unknown>>;
  /** Whether the TOTP row needs a refresh each second. */
  totpField: { readonly item: ItemView; readonly node: HTMLElement; readonly left: HTMLElement } | null;
  shownMinutes: number;
  /** The full list as last rendered (a sync re-renders only when it changed). */
  listJson: string;
  /** Item icons (data-model §17): decoded RGBA by icon key, RAM only, gone with the session. */
  icons: Map<string, Uint8Array | null>;
  /** Which page is shown: the items, the codes (AP-D4), or Paste (D72, paste.md §8.7). */
  tab: Tab;
  /** The codes page's search. */
  codesQuery: string;
  /** The codes list as last read (**secrets**: RAM only), when, and the rows shown, updated each second. */
  codes: { rows: OtpRow[]; readAt: number; shown: { readonly row: OtpRow; readonly code: HTMLElement; readonly left: HTMLElement }[] } | null;
  /** The Paste page (its socket, list and composer live as long as the session). */
  paste: PasteController | null;
  /** The pending `vault`-nudge sync. */
  nudgeTimer: number | null;
}

/**
 * The account's UI theme (data-model §2.9): <html data-theme> picks the token set (themes.css). The
 * viewer follows the account and can't change it; the last value is cached in IndexedDB for the
 * sign-in page and /ceremony.
 */
let shownTheme: ThemeId = "graphite";

function applyTheme(t: ThemeId): void {
  shownTheme = t;
  document.documentElement.setAttribute("data-theme", t);
}

/**
 * The session's theme, or null if it can't say now or doesn't know it yet (before the first sync):
 * the page then keeps the cached theme, never the default for a moment (owner report 2026-11-19).
 * Never a reason to end the session.
 */
function sessionTheme(session: WebSession): ThemeId | null {
  try {
    return sessionThemeOf(session.theme());
  } catch {
    return null;
  }
}

/** After a sign-in or a sync: the session's theme, shown and cached (best effort, never after an end). */
async function followSessionTheme(l: Live): Promise<void> {
  const t = sessionTheme(l.session);
  if (t === null || l.ending || live !== l) return;
  // An attribute and one line of text only: no re-render, so an open master-password (re-auth)
  // field or a typed search keeps what it has.
  applyTheme(t);
  const note = app.querySelector('[data-testid="theme-note"]');
  if (note !== null) note.textContent = themeNote(t);
  await device.saveTheme(t).catch(() => undefined);
}

let live: Live | null = null;

async function startSession(session: WebSession): Promise<void> {
  const l: Live = {
    session,
    absoluteExpiresAt: session.absoluteExpiresAt(),
    lastActivity: Date.now(),
    view: INITIAL_VIEW,
    recovery: false,
    actions: [],
    notices: [],
    timers: [],
    ending: false,
    copyId: 0,
    copied: null,
    inflight: new Set(),
    totpField: null,
    shownMinutes: -1,
    listJson: "",
    icons: new Map(),
    tab: "items",
    codesQuery: "",
    codes: null,
    paste: null,
    nudgeTimer: null,
  };
  live = l;
  l.paste = new PasteController(pasteHost(l));
  for (const ev of ["pointerdown", "keydown", "wheel", "touchstart"] as const) {
    window.addEventListener(ev, activity, { passive: true, capture: true });
  }
  window.addEventListener("focus", () => {
    activity();
    clipboardCheck();
  });
  document.addEventListener("visibilitychange", () => {
    // D22 also locks at screen lock / suspend; a page can't see either, so hiding the tab doesn't
    // lock. Coming back counts as activity only once the idle check below has had its say.
    if (document.visibilityState === "visible") tick();
    if (document.visibilityState === "visible" && live !== null && !live.ending) {
      activity();
      clipboardCheck();
    }
  });
  const t = sessionTheme(session);
  if (t !== null) {
    applyTheme(t);
    void device.saveTheme(t).catch(() => undefined);
  }
  signOutBtn.hidden = false;
  statusEl.hidden = false;
  l.timers.push(window.setInterval(tick, 1000));
  l.timers.push(window.setInterval(() => void fresh(), FRESH_EVERY_MS));
  l.timers.push(window.setInterval(() => void resync(), SYNC_EVERY_MS));
  renderApp();
  tick();
  // Pastes (D72): root, devices, the first list, then the socket; independent of the items.
  void l.paste.start();
  // The sign-in already synced; one more sync gives the report (a pending recovery, §4.12).
  await resync();
}

/** What the Paste page gets from the page around it. */
function pasteHost(l: Live): ConstructorParameters<typeof PasteController>[0] {
  return {
    session: l.session,
    alive,
    sessionError,
    track: (p) => track(l, p),
    persistState: async () => {
      if (l.ending || live !== l) return;
      await device.saveState(l.session.username(), l.session.deviceState());
    },
    copy: (value, clear, out) => copy(out, value, clear),
    vaultNudge: () => {
      if (l.ending || live !== l) return;
      if (l.nudgeTimer !== null) clearTimeout(l.nudgeTimer);
      l.nudgeTimer = window.setTimeout(() => {
        l.nudgeTimer = null;
        void resync();
      }, VAULT_NUDGE_MS);
    },
    showPaste: () => dispatchTab("paste"),
    shown: () => l.tab === "paste",
    // This browser's paste settings (paste.md §9) in the viewer's IndexedDB (orchestrator
    // 2026-11-25); read strictly, malformed = everything off.
    settings: {
      load: async () => parseSettings(await device.loadPasteSettings()),
      save: async (s) => {
        if (l.ending || live !== l) return;
        await device.savePasteSettings(s);
      },
    },
    parseFrame: (frame) => parseWsMessage(frame),
  };
}

function dispatchTab(tab: Tab): void {
  const l = live;
  if (l === null || !alive() || l.tab === tab) return;
  if (l.tab === "paste") l.paste?.hidden();
  l.tab = tab;
  renderApp();
}

/** The Paste page's end: socket closed, its RAM dropped (lock, sign-out, forget, leaving). */
function stopPaste(l: Live): void {
  if (l.nudgeTimer !== null) clearTimeout(l.nudgeTimer);
  l.nudgeTimer = null;
  l.paste?.stop();
}

function activity(): void {
  if (live !== null && !live.ending && sessionVerdict(Date.now(), live.lastActivity, live.absoluteExpiresAt) === "ok") {
    live.lastActivity = Date.now();
  }
}

function tick(): void {
  const l = live;
  if (l === null || l.ending) return;
  const now = Date.now();
  const v = sessionVerdict(now, l.lastActivity, l.absoluteExpiresAt);
  if (v !== "ok") {
    void endSession(v);
    return;
  }
  const m = idleMinutesLeft(now, l.lastActivity);
  if (m !== l.shownMinutes) {
    l.shownMinutes = m;
    // The line in its own span, so it ends in an ellipsis where the header is too narrow (Kreatura's Plex Mono at phone width).
    statusEl.replaceChildren(ICONS.dot(), el("span", "status-text", statusLine(m)));
  }
  if (l.totpField !== null) renderTotp(l, l.totpField.item, l.totpField.node, l.totpField.left);
  if (l.tab === "codes") refreshCodes(l, now);
  // A refreshed token (api §18.5): the paste socket can't re-auth, so it reconnects with the new cookie.
  l.paste?.checkToken(tokenExpiry(l));
}

/** Tracks a server call of `l` until it settles (see `Live.inflight`). */
function track<T>(l: Live, p: Promise<T>): Promise<T> {
  l.inflight.add(p);
  const done = (): void => {
    l.inflight.delete(p);
  };
  p.then(done, done);
  return p;
}

/**
 * Drops the keys now and waits (bounded) for the server side: `lock()` / `signOut()` while a call runs
 * only marks the session, and that call sends `session/end` when it finishes. Reloading before it
 * would cut that request off.
 */
async function finishCalls(l: Live, end: Promise<void>): Promise<void> {
  await within(Promise.allSettled([end, ...l.inflight]), 3000);
}

async function fresh(): Promise<void> {
  const l = live;
  if (l === null || l.ending) return;
  try {
    await track(l, l.session.ensureFresh());
  } catch (e) {
    sessionError(codeOf(e));
  }
}

/** The session token's expiry (ms), or null while another call holds the session. */
function tokenExpiry(l: Live): number | null {
  try {
    return l.session.tokenExpiresAt();
  } catch {
    return null;
  }
}

async function resync(): Promise<void> {
  const l = live;
  if (l === null || l.ending) return;
  try {
    const report = await track(l, l.session.sync());
    // Ending (lock, sign out, forget) meanwhile: save nothing, or Forget could recreate the database.
    if (l.ending || live !== l) return;
    const recovery = recoveryPending(report);
    await device.saveState(l.session.username(), l.session.deviceState()).catch(() => undefined);
    if (l.ending || live !== l) return;
    await followSessionTheme(l);
    if (l.ending || live !== l) return;
    const board = await openActions(l);
    if (l.ending || live !== l) return;
    // Re-render only when something shown changed, so a sync doesn't drop an open master-password field.
    const list = read(() => l.session.search(""), false);
    const actionsChanged = board !== null && boardKey(board.actions, board.notices) !== boardKey(l.actions, l.notices);
    if (board !== null) {
      l.actions = board.actions;
      l.notices = board.notices;
    }
    if (recovery !== l.recovery || actionsChanged || (list !== null && list !== l.listJson)) {
      l.recovery = recovery;
      renderApp();
    } else {
      refreshActionBanners(l);
    }
  } catch (e) {
    sessionError(codeOf(e));
  }
}

/** An error from a server call while signed in: session / verify / native ones end the session. */
function sessionError(code: string): void {
  const e = errorText(code);
  if (e.action === "session") void endSession("session");
  else if (e.action === "verify") void endSession("verify");
  else if (e.action === "native") void endSession("native");
  else if (e.action === "reenrol") void endSession("session");
  // retry (offline, rate limited, busy): keep going; the next tick tries again.
}

/** Lock = reload (crypto §11): the keys are dropped in WASM, `session/end {lock}`, then a new realm. */
async function endSession(reason: EndReason): Promise<void> {
  const l = live;
  if (l === null || l.ending) return;
  l.ending = true;
  for (const t of l.timers) clearInterval(t);
  stopPaste(l);
  dropDrawnIcons();
  setReason(reason);
  await clearClipboardNow(l);
  await finishCalls(l, l.session.lock());
  window.location.reload();
}

/** The clipboard clear at lock / sign-out / forget: at once, if the copy is still ours (review I2). */
async function clearClipboardNow(l: Live): Promise<void> {
  if (l.copied !== null) await within(clearIfOurs(l, true), 1500);
}

/** Header "Sign out" (owner, 2026-11-18): ends the session (the device stays enrolled), then reloads. */
async function signOutClicked(): Promise<void> {
  const l = live;
  if (l === null || l.ending) return;
  l.ending = true;
  for (const t of l.timers) clearInterval(t);
  stopPaste(l);
  dropDrawnIcons();
  await clearClipboardNow(l);
  await finishCalls(l, l.session.signOut());
  window.location.reload();
}

/**
 * "Forget this browser" (owner, 2026-11-18; api.md §4.10 logout): revokes this device on the server,
 * then deletes the IndexedDB database (CryptoKey + device state) and reloads. If the revoke fails
 * (offline), the local data is deleted anyway and the sign-in says the old device stays in the desktop
 * app's device list until it is revoked there.
 */
async function forgetConfirmed(): Promise<void> {
  const l = live;
  if (l === null || l.ending) return;
  l.ending = true;
  for (const t of l.timers) clearInterval(t);
  stopPaste(l);
  dropDrawnIcons();
  await clearClipboardNow(l);
  let reason: EndReason = "forgotten";
  allowSelfRevoke(true);
  try {
    await l.session.forgetDevice();
  } catch {
    reason = "forgotten_offline";
  }
  let wiped = false;
  try {
    wiped = await device.wipe();
  } catch {
    wiped = false;
  }
  if (!wiped && reason === "forgotten") reason = "forgotten_blocked";
  setReason(reason);
  window.location.reload();
}

signOutBtn.addEventListener("click", () => void signOutClicked());

/**
 * Every user action checks the idle and 12 h limits itself before it touches WASM, so a click that
 * runs before an overdue tick (after a suspend, throttled timers) can't copy after the limit (review L3).
 */
function alive(): boolean {
  const l = live;
  if (l === null || l.ending) return false;
  const v = sessionVerdict(Date.now(), l.lastActivity, l.absoluteExpiresAt);
  if (v === "ok") return true;
  void endSession(v);
  return false;
}

function dispatch(a: ViewAction): void {
  if (live === null || !alive()) return;
  live.view = reduceView(live.view, a);
  renderApp();
}

/** A WASM read; `busy` (an async call is running) gives `null` and a re-render shortly after. */
function read<T>(f: () => T, retry = true): T | null {
  try {
    return f();
  } catch (e) {
    const code = codeOf(e);
    if (code === "busy") {
      if (retry) setTimeout(() => renderApp(), 250);
      return null;
    }
    sessionError(code);
    return null;
  }
}

function renderApp(): void {
  const l = live;
  if (l === null || l.ending) return;
  const focused = document.activeElement;
  const hadSearchFocus = focused instanceof HTMLInputElement && focused.classList.contains("search-input");
  const caret = hadSearchFocus ? focused.selectionStart : null;
  l.totpField = null;
  l.codes = null;
  if (l.tab === "paste" && l.paste !== null) {
    renderPastePage(l);
    return;
  }
  if (l.tab === "codes") {
    renderCodesPage(l);
    restoreSearchFocus(hadSearchFocus, caret);
    return;
  }
  const allJson = read(() => l.session.search(""));
  // A master password typed into a re-auth field but not sent leaves no value behind (review L5).
  for (const i of app.querySelectorAll<HTMLInputElement>('input[type="password"]')) i.value = "";
  if (allJson === null) return;
  l.listJson = allJson;
  const all = parseList(allJson);
  const rows = read(() => parseList(l.session.search(l.view.query)));
  if (rows === null) return;

  const page = el("div", l.view.showItem ? "viewer show-item" : "viewer");
  if (l.recovery) page.append(recoveryBanner());
  page.append(...actionBanners(l));
  page.append(tabBar(l));
  const panes = el("div", "panes");
  panes.append(listPane(l, rows, all.length), detailPane(l));
  page.append(panes);
  app.replaceChildren(page);
  restoreSearchFocus(hadSearchFocus, caret);
}

function restoreSearchFocus(had: boolean, caret: number | null): void {
  if (!had) return;
  const s = app.querySelector<HTMLInputElement>(".search-input");
  if (s !== null) {
    s.focus();
    if (caret !== null) s.setSelectionRange(caret, caret);
  }
}

/**
 * Keyless mode (api.md §19.2, IP-8): the account's open delayed actions and the ended ones worth a
 * notice (D89, IP-9 L7), or null when they couldn't be read this time (the banners stay as they
 * were). A build without keyless mode asks nothing.
 */
async function openActions(l: Live): Promise<{ actions: ActionView[]; notices: NoticeView[] } | null> {
  if (!allowsKeyless(compiledPolicyJson())) return { actions: [], notices: [] };
  try {
    // The server's text is cleaned by the core (WASM cleanDisplayText; review L6, D95).
    const actions = parseActions(await track(l, l.session.actions()), cleanDisplayText);
    if (actions === null) return null;
    const notices = parseNotices(await track(l, l.session.actionNotices()), cleanDisplayText);
    return notices === null ? null : { actions, notices };
  } catch (e) {
    // A session error ends the session as any other call's would; anything else waits for the next sync.
    const code = codeOf(e);
    if (errorText(code).action === "session") throw e;
    return null;
  }
}

function actionsKey(list: readonly ActionView[]): string {
  return list.map((a) => `${a.actionId}:${a.state}`).join(",");
}

function boardKey(actions: readonly ActionView[], notices: readonly NoticeView[]): string {
  return `${actionsKey(actions)}|${notices.map((n) => `${n.actionId}:${n.endReason}`).join(",")}`;
}

/** Read-only banners: the viewer never cancels (crypto §26.2); each says where to cancel. */
function actionBanners(l: Live): HTMLElement[] {
  const now = Date.now();
  const banners = l.actions.map((a) => {
    const b = message("danger", bodyText(a, now), leadText(a.kind));
    b.classList.add("banner", "action-banner");
    b.setAttribute("data-action", a.actionId);
    return b;
  });
  // D89 (IP-9 L7): ended actions worth a notice, as the desktop app shows them.
  const notices = l.notices.map((n) => {
    const b = message("attention", noticeBody(n), noticeLead(n));
    b.classList.add("banner", "action-notice");
    b.setAttribute("data-notice", n.actionId);
    return b;
  });
  return [...banners, ...notices];
}

/** Updates the banners' "takes effect in" text in place (no re-render: an open field stays). */
function refreshActionBanners(l: Live): void {
  const now = Date.now();
  for (const a of l.actions) {
    const t = app.querySelector(`.action-banner[data-action="${CSS.escape(a.actionId)}"] .msg-text`);
    if (t === null) continue;
    t.replaceChildren(el("b", undefined, leadText(a.kind)), " ", bodyText(a, now));
  }
}

function recoveryBanner(): HTMLElement {
  const b = message("danger", RECOVERY_TEXT);
  b.classList.add("banner");
  return b;
}

/**
 * The Paste page: its section is built once (paste.ts) and kept, so a re-render (a sync, the recovery
 * banner) never drops what is typed in the composer or the focus; only the frame around it changes.
 */
function renderPastePage(l: Live): void {
  const p = l.paste;
  if (p === null) return;
  const page = app.querySelector<HTMLElement>(".viewer.show-paste");
  const banners = `${l.recovery}|${boardKey(l.actions, l.notices)}`;
  if (page !== null && page.contains(p.root) && page.getAttribute("data-banners") === banners) return;
  for (const i of app.querySelectorAll<HTMLInputElement>('input[type="password"]')) i.value = "";
  const next = el("div", "viewer show-paste");
  next.setAttribute("data-banners", banners);
  if (l.recovery) next.append(recoveryBanner());
  next.append(...actionBanners(l));
  next.append(tabBar(l), p.root);
  app.replaceChildren(next);
}

/** "Items" | "Codes" | "Paste" (paste.md §8.7: a Paste page next to the item list; AP-D4: the codes list). */
function tabBar(l: Live): HTMLElement {
  const nav = el("nav", "tabs");
  nav.setAttribute("aria-label", "Pages");
  for (const [id, label] of [
    ["items", "Items"],
    ["codes", "Codes"],
    ["paste", "Paste"],
  ] as const) {
    const b = button(label, l.tab === id ? "tab tab-on" : "tab", () => dispatchTab(id));
    b.setAttribute("data-testid", `tab-${id}`);
    if (l.tab === id) b.setAttribute("aria-current", "page");
    nav.append(b);
  }
  return nav;
}

function listPane(l: Live, rows: ListRow[], total: number): HTMLElement {
  const sec = el("section", "list");
  sec.setAttribute("aria-label", "Items");
  const box = el("label", "search");
  const input = el("input", "search-input");
  input.type = "search";
  input.value = l.view.query;
  input.placeholder = searchPlaceholder(total);
  input.setAttribute("aria-label", "Search");
  input.autocomplete = "off";
  input.spellcheck = false;
  input.addEventListener("input", () => dispatch({ kind: "query", query: input.value }));
  box.append(ICONS.search(), input);
  const head = el("span", "list-head", listHead(l.view.query, rows.length));
  head.setAttribute("role", "status");
  const list = el("div", "rows");
  for (const r of rows) {
    const selected = l.view.open !== null && l.view.open.itemId === r.itemId && l.view.open.vaultId === r.vaultId;
    const b = el("button", selected ? "row row-selected" : "row");
    b.type = "button";
    if (selected) b.setAttribute("aria-current", "true");
    const tile = el("span", `tile tile-${hueOf(r.title)}`, tileLetter(r.title));
    tile.setAttribute("aria-hidden", "true");
    withIcon(l, tile, r.vaultId, r.itemId, r.icon);
    const text = el("span", "row-text");
    text.append(el("span", "row-title", r.title), el("span", "row-sub", rowSubline(r)));
    b.append(tile, text);
    b.addEventListener("click", () => dispatch({ kind: "open", vaultId: r.vaultId, itemId: r.itemId }));
    list.append(b);
  }
  sec.append(box, head, list);
  sec.append(forgetBlock());
  // No settings here (read-only): the account's theme and where to change it.
  const note = el("p", "hint theme-note", themeNote(shownTheme));
  note.setAttribute("data-testid", "theme-note");
  sec.append(note);
  return sec;
}

function forgetBlock(): HTMLElement {
  const wrap = el("div", "forget");
  const open = button("Forget this browser", "btn-link", () => {
    const q = el("div", "confirm");
    q.setAttribute("role", "alertdialog");
    q.setAttribute("aria-label", "Forget this browser");
    q.append(
      el("p", "confirm-title", "Forget this browser?"),
      el("p", "confirm-text", "This browser will need to be set up again (master password + security key). Its device is revoked on the server and its data here is deleted."),
    );
    const row = el("div", "actions");
    const yes = button("Forget this browser", "btn btn-danger", () => {
      yes.disabled = true;
      no.disabled = true;
      q.append(message("progress", "Forgetting this browser…"));
      void forgetConfirmed();
    });
    const no = button("Cancel", "btn", () => wrap.replaceChildren(open));
    row.append(yes, no);
    q.append(row);
    wrap.replaceChildren(q);
    no.focus();
  });
  wrap.append(open);
  return wrap;
}

// ---- item icons (data-model §17): list rows and the item header only ---------------------------------

let iconObserver: IntersectionObserver | null = null;
const iconWaiting = new WeakMap<Element, () => void>();

const DOM_PAINT: PaintDeps = {
  scratch: (side) => {
    const c = document.createElement("canvas");
    c.width = side;
    c.height = side;
    return c;
  },
  makeImage: (d, w, h) => new ImageData(d, w, h),
};

/** Drawn icons, redrawn when devicePixelRatio changes (another screen, zoom); disconnected ones go. */
const drawnIcons = new Map<HTMLCanvasElement, { rgba: Uint8Array; cssPx: number }>();
let dprWatch: { mq: MediaQueryList; f: () => void } | null = null;

function watchDpr(): void {
  if (dprWatch !== null || typeof matchMedia !== "function") return;
  const mq = matchMedia(dprQuery(window.devicePixelRatio));
  const f = (): void => {
    dprWatch = null;
    for (const [c, d] of drawnIcons) {
      if (!c.isConnected) drawnIcons.delete(c);
      else paintIcon(c, d.rgba, d.cssPx, window.devicePixelRatio, DOM_PAINT);
    }
    if (drawnIcons.size > 0) watchDpr();
  };
  mq.addEventListener("change", f, { once: true });
  dprWatch = { mq, f };
}

/** The session ended: no pixels kept for redraws. */
function dropDrawnIcons(): void {
  drawnIcons.clear();
  if (dprWatch !== null) dprWatch.mq.removeEventListener("change", dprWatch.f);
  dprWatch = null;
}

/**
 * Swaps the letter `tile` for the login's icon once the tile is visible: pixels from the core
 * (`WebSession.itemIcon`, PNG never parsed here; 64×64, or 32×32 legacy), cached by icon key, drawn
 * on a <canvas> whose backing store is the tile's CSS size × devicePixelRatio, scaled with
 * high-quality smoothing from ImageData (no blob:/data: URLs, no CSP change). No key, no icon or any
 * error: the letter stays.
 */
function withIcon(l: Live, tile: HTMLElement, vaultId: string, itemId: string, key: string | null): void {
  if (key === null) return;
  const draw = (): void => {
    if (live !== l || l.ending || !tile.isConnected) return;
    const rgba = cachedIcon(l.icons, key, () => l.session.itemIcon(vaultId, itemId));
    const side = rgba === null ? null : iconSide(rgba);
    if (rgba === null || side === null) return;
    // The tile's CSS size (the canvas takes its classes, so it keeps it).
    const cssPx = tile.offsetWidth > 0 ? tile.offsetWidth : side;
    const c = el("canvas", `${tile.className} tile-icon`);
    c.setAttribute("aria-hidden", "true");
    c.setAttribute("data-testid", "item-icon");
    c.setAttribute("data-icon-px", String(side));
    if (!paintIcon(c, rgba, cssPx, window.devicePixelRatio, DOM_PAINT)) return;
    tile.replaceWith(c);
    for (const k of drawnIcons.keys()) if (!k.isConnected) drawnIcons.delete(k);
    drawnIcons.set(c, { rgba, cssPx });
    watchDpr();
  };
  if (typeof IntersectionObserver !== "function") {
    queueMicrotask(draw);
    return;
  }
  iconObserver ??= new IntersectionObserver((entries) => {
    for (const e of entries) {
      if (!e.isIntersecting) continue;
      iconObserver?.unobserve(e.target);
      const f = iconWaiting.get(e.target);
      iconWaiting.delete(e.target);
      f?.();
    }
  });
  iconWaiting.set(tile, draw);
  iconObserver.observe(tile);
}

function detailPane(l: Live): HTMLElement {
  const main = el("main", "detail");
  const open = l.view.open;
  if (open === null) {
    main.classList.add("detail-empty");
    main.append(el("p", "hint", "Choose an item to see it."));
    return main;
  }
  const item = read(() => parseItem(l.session.item(open.vaultId, open.itemId)));
  if (item === null) {
    main.append(el("p", "hint", "This item isn't there any more."));
    return main;
  }
  const back = button("← Results", "back", () => dispatch({ kind: "back" }));
  const head = el("div", "item-head");
  const tile = el("span", `tile tile-lg tile-${hueOf(item.title)}`, tileLetter(item.title));
  tile.setAttribute("aria-hidden", "true");
  // The header shows the icon the list row names (the item JSON carries none).
  const row = parseList(l.listJson).find((r) => r.vaultId === open.vaultId && r.itemId === open.itemId);
  withIcon(l, tile, open.vaultId, open.itemId, row?.icon ?? null);
  const titles = el("span", "item-titles");
  titles.append(el("h1", "item-title", item.title));
  const sub = itemSubline(item);
  if (sub !== null) titles.append(el("span", "item-sub", sub));
  head.append(tile, titles);

  const card = el("div", "fields");
  for (const f of item.fields) card.append(fieldRow(l, item, f));
  for (const u of item.urls) card.append(plainRow("Website", u, "url"));
  main.append(back, head, card);
  if (item.type === "login") {
    const pk = passkeySection(l, item);
    if (pk !== null) main.append(pk);
  }
  if (item.sensitive) main.append(el("p", "hint", "Sensitive item: copying a hidden value asks for your master password again."));
  if (item.attachmentCount > 0) {
    main.append(el("p", "hint", `${item.attachmentCount === 1 ? "1 attachment" : `${item.attachmentCount} attachments`}: open them in the desktop app.`));
  }
  if (item.newerVersion) main.append(el("p", "hint", NEWER_VERSION_TEXT));
  const manage = el("div", "manage");
  const mt = el("span");
  mt.append("The web viewer is read-only. ", el("b", undefined, "Manage in the desktop app"), " to edit, rotate or delete.");
  manage.append(ICONS.pencil(), mt);
  main.append(manage);
  return main;
}

// ---- the codes list (D111, AP-D4; TM-R61, TM-R62) ------------------------------------------------

/** `otpList()` read now; null (and the old list kept) while another call runs or on a malformed answer. */
function readCodes(l: Live): OtpRow[] | null {
  const json = read(() => l.session.otpList(), false);
  return json === null ? null : parseOtpList(json);
}

/** The Codes page: every TOTP code, searchable, with its countdown; copy only (no HOTP, no seeds). */
function renderCodesPage(l: Live): void {
  const rows = readCodes(l);
  if (rows === null) {
    setTimeout(() => {
      if (live === l && l.tab === "codes") renderApp();
    }, 250);
    return;
  }
  for (const i of app.querySelectorAll<HTMLInputElement>('input[type="password"]')) i.value = "";
  const page = el("div", "viewer show-codes");
  if (l.recovery) page.append(recoveryBanner());
  page.append(...actionBanners(l));
  page.append(tabBar(l));
  const sec = el("section", "codes");
  sec.setAttribute("aria-label", "Codes");
  const box = el("label", "search");
  const input = el("input", "search-input");
  input.type = "search";
  input.value = l.codesQuery;
  input.placeholder = rows.length === 1 ? "Search 1 code" : `Search ${rows.length} codes`;
  input.setAttribute("aria-label", "Search codes");
  input.autocomplete = "off";
  input.spellcheck = false;
  input.addEventListener("input", () => {
    if (!alive()) return;
    l.codesQuery = input.value;
    renderApp();
  });
  box.append(ICONS.search(), input);
  const shown = filterOtp(rows, l.codesQuery);
  const head = el("span", "list-head", codesHead(l.codesQuery, shown.length));
  head.setAttribute("role", "status");
  const list = el("div", "code-rows");
  const now = Date.now();
  l.codes = { rows, readAt: now, shown: [] };
  for (const r of shown) list.append(codeRow(l, r, now));
  sec.append(box, head, list);
  if (rows.length === 0) sec.append(el("p", "hint", "No item has a time-based one-time code."));
  sec.append(el("p", "hint", "Read-only. Add or change one-time codes in the desktop app."));
  page.append(sec);
  app.replaceChildren(page);
}

function codeRow(l: Live, r: OtpRow, now: number): HTMLElement {
  const row = el("div", "code-row");
  row.setAttribute("data-item", r.itemId);
  const tile = el("span", `tile tile-${hueOf(r.title)}`, tileLetter(r.title));
  tile.setAttribute("aria-hidden", "true");
  const text = el("span", "row-text");
  text.append(el("span", "row-title", r.title), el("span", "row-sub", otpSubline(r)));
  const out = el("div", "field-out");
  out.setAttribute("aria-live", "polite");
  const code = el("span", "code-value");
  const left = el("span", "otp-left");
  if (r.sensitive) {
    code.classList.add("field-masked");
    code.textContent = MASK;
    code.setAttribute("aria-label", "One-time code hidden");
    left.textContent = "Sensitive";
    row.append(tile, text, code, left, copyButton(out, () => sensitiveCode(l, r, out), true));
  } else if (r.code === null) {
    left.textContent = "Open it in the desktop app";
    row.append(tile, text, left);
  } else {
    showCode(r, code, left, secondsLeft(r, now, now));
    l.codes?.shown.push({ row: r, code, left });
    row.append(tile, text, code, left, codeCopyButton(l, r, out));
  }
  row.append(out);
  return row;
}

function showCode(r: OtpRow, code: HTMLElement, left: HTMLElement, s: number | null): void {
  code.textContent = r.code === null ? "" : groupCode(r.code);
  const n = Math.max(0, s ?? 0);
  left.textContent = `${n} s`;
  left.setAttribute("aria-label", `changes in ${n} seconds`);
}

/** Copies a listed code (the list is read again first if it ran out), cleared at its period end (TM-R62). */
function codeCopyButton(l: Live, r: OtpRow, out: HTMLElement): HTMLButtonElement {
  return button("Copy", "btn-copy", () => {
    if (!alive() || l.codes === null) return;
    refreshCodes(l, Date.now());
    const c = l.codes;
    if (c === null) return;
    const cur = c.rows.find((x) => x.vaultId === r.vaultId && x.itemId === r.itemId);
    const s = cur === undefined ? null : secondsLeft(cur, c.readAt, Date.now());
    if (cur === undefined || cur.code === null || s === null || s <= 0) return;
    void copy(out, cur.code, true, codeClearMs(s));
  });
}

/** A D24 item's code: only after the re-auth (TM-R61: never fetched on its own), copied, not shown. */
function sensitiveCode(l: Live, r: OtpRow, out: HTMLElement): Promise<string | null> {
  if (!alive()) return Promise.resolve(null);
  return askMp(l, r.vaultId, r.itemId, `otp-${r.itemId}`, `Master password to copy the code for ${r.title}`, out).then((ok) => {
    if (!ok || !alive()) return null;
    try {
      const t = parseTotp(l.session.totp(r.vaultId, r.itemId));
      if (t === null) return null;
      // copyButton copies with the usual 30 s; the period end comes first when sooner (TM-R62).
      void copy(out, t.code, true, codeClearMs(t.remainingS));
      return null;
    } catch (e) {
      const code = codeOf(e);
      const t = errorText(code);
      if (t.action === "session" || t.action === "verify" || t.action === "native") sessionError(code);
      else out.replaceChildren(message("attention", t.text));
      return null;
    }
  });
}

/** Each second on the Codes page: the countdowns in place; a code that ran out reads the list again. */
function refreshCodes(l: Live, now: number): void {
  const c = l.codes;
  if (c === null) return;
  if (listStale(c.rows, c.readAt, now)) {
    const rows = readCodes(l);
    if (rows !== null) {
      // A changed list (a sync added or removed one) draws the page again; else the codes in place.
      const key = (x: readonly OtpRow[]): string => x.map((r) => `${r.vaultId}/${r.itemId}/${r.sensitive}/${r.code === null}`).join(",");
      if (key(rows) !== key(c.rows)) {
        renderApp();
        return;
      }
      c.rows = rows;
      c.readAt = now;
      c.shown = c.shown.map((s) => ({ ...s, row: rows.find((r) => r.vaultId === s.row.vaultId && r.itemId === s.row.itemId) ?? s.row }));
    }
  }
  for (const s of c.shown) showCode(s.row, s.code, s.left, secondsLeft(s.row, c.readAt, now));
}

// ---- passkeys (read only, AP-D4) ------------------------------------------------------------------

/** A login's passkeys, read only: no add, rename or delete here (TM-R65); null when it has none. */
function passkeySection(l: Live, item: ItemView): HTMLElement | null {
  let list;
  try {
    list = parsePasskeys(l.session.passkeys(item.vaultId, item.itemId));
  } catch (e) {
    // `busy` (a sync runs): left out this time; a session error ends the session as elsewhere.
    const code = codeOf(e);
    if (code !== "busy" && errorText(code).action === "session") sessionError(code);
    return null;
  }
  if (list === null || list.length === 0) return null;
  const sec = el("section", "passkeys");
  sec.setAttribute("aria-label", "Passkeys");
  sec.append(el("h2", "section-title", list.length === 1 ? "1 passkey" : `${list.length} passkeys`));
  const card = el("div", "fields");
  for (const p of list) {
    const row = el("div", "field passkey");
    row.setAttribute("data-passkey", p.credentialId);
    const text = el("span", "row-text");
    text.append(el("span", "row-title", cleanDisplayText(passkeyName(p))), el("span", "row-sub", cleanDisplayText(passkeySubline(p))), el("span", "row-sub passkey-dates", passkeyDates(p)));
    row.append(ICONS.key(), text);
    card.append(row);
  }
  sec.append(card, el("p", "hint", "Rename or delete passkeys in the desktop app."));
  return sec;
}

/** A row with a value the page already has (a website), copied without WASM. */
function plainRow(label: string, value: string, id: string): HTMLElement {
  const row = el("div", "field");
  row.setAttribute("data-field", id);
  const out = el("div", "field-out");
  row.append(el("span", "field-label", label), el("span", "field-value", value), copyButton(out, () => Promise.resolve(value)));
  row.append(out);
  return row;
}

function fieldRow(l: Live, item: ItemView, f: FieldView): HTMLElement {
  const row = el("div", "field");
  row.setAttribute("data-field", f.id);
  const out = el("div", "field-out");
  out.setAttribute("aria-live", "polite");
  const label = el("span", "field-label", f.label);
  let value: HTMLElement;
  if (!f.concealed) {
    value = el("span", f.kind === "attribute" || f.id === "public_key" || f.id === "fingerprint" ? "field-value field-mono" : "field-value", f.value ?? "");
  } else if (f.id === "otp" && !item.sensitive && !item.newerVersion) {
    value = el("span", "field-value field-otp");
    const left = el("span", "otp-left");
    const wrap = el("span", "field-value-wrap");
    wrap.append(value, left);
    l.totpField = { item, node: value, left };
    renderTotp(l, item, value, left);
    const needsMp = item.sensitive && f.concealed;
    row.append(label, wrap, copyButton(out, () => getValue(l, item, f, out), needsMp));
    row.append(out);
    return row;
  } else {
    value = el("span", "field-value field-masked", MASK);
    value.setAttribute("aria-label", `${f.label} hidden`);
  }
  if (f.copyable) {
    const needsMp = item.sensitive && f.concealed;
    row.append(label, value, copyButton(out, () => getValue(l, item, f, out), needsMp));
  } else {
    row.append(label, value);
  }
  row.append(out);
  return row;
}

function renderTotp(l: Live, item: ItemView, node: HTMLElement, left: HTMLElement): void {
  // While a sync runs the code keeps its last value (no re-render: that would drop an open form).
  const t = read(() => parseTotp(l.session.totp(item.vaultId, item.itemId)), false);
  if (t === null) return;
  node.textContent = groupCode(t.code);
  left.textContent = `${t.remainingS} s`;
  left.setAttribute("aria-label", `changes in ${t.remainingS} seconds`);
}

/**
 * The value of a concealed field from WASM. A sensitive item (D24) asks for the master password
 * first, in a small field under the row (this is the viewer's own page, not UI embedded in a site).
 */
function getValue(l: Live, item: ItemView, f: FieldView, out: HTMLElement): Promise<string | null> {
  if (!alive()) return Promise.resolve(null);
  if (!f.concealed) return Promise.resolve(f.value);
  if (!item.sensitive) return Promise.resolve(copyOf(l, item, f, out));
  return askMp(l, item.vaultId, item.itemId, f.id, `Master password to copy ${f.label.toLowerCase()}`, out).then((ok) => (ok ? copyOf(l, item, f, out) : null));
}

/**
 * The D24 re-auth: asks for the master password in a small field under the row (this is the viewer's
 * own page, not UI embedded in a site) and calls `reauthenticate`; true once it succeeded.
 */
function askMp(l: Live, vaultId: string, itemId: string, idPart: string, labelText: string, out: HTMLElement): Promise<boolean> {
  return new Promise((resolve) => {
    const form = el("form", "reauth");
    form.noValidate = true;
    const id = `re-${idPart.replace(/[^A-Za-z0-9_-]/g, "_")}`;
    const lab = el("label", "label", labelText);
    lab.htmlFor = id;
    const input = el("input", "input input-mp");
    input.id = id;
    input.type = "password";
    // Typed each time (D24): no password manager filling it in (review V2).
    input.autocomplete = "off";
    const ok = el("button", "btn btn-primary btn-sm", "Copy");
    ok.type = "submit";
    const cancel = button("Cancel", "btn btn-sm", () => {
      out.replaceChildren();
      resolve(false);
    });
    const row = el("div", "actions");
    row.append(ok, cancel);
    form.append(lab, input, row);
    out.replaceChildren(form);
    input.focus();
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      if (input.value === "") return;
      const mp = takeMp(input);
      input.disabled = true;
      ok.disabled = true;
      form.append(message("progress", "Checking…"));
      void paint().then(() => {
        try {
          l.session.reauthenticate(vaultId, itemId, mp);
        } catch (e) {
          const code = codeOf(e);
          const t = errorText(code);
          if (t.action === "session") {
            void endSession("session");
            resolve(false);
            return;
          }
          out.replaceChildren(message("attention", code === "invalid_credentials" ? "Wrong master password." : t.text));
          resolve(false);
          return;
        } finally {
          mp.fill(0);
        }
        out.replaceChildren();
        resolve(true);
      });
    });
  });
}

function copyOf(l: Live, item: ItemView, f: FieldView, out: HTMLElement): string | null {
  try {
    return l.session.copyValue(item.vaultId, item.itemId, f.id);
  } catch (e) {
    const code = codeOf(e);
    const t = errorText(code);
    if (t.action === "session" || t.action === "verify" || t.action === "native") sessionError(code);
    else out.replaceChildren(message("attention", t.text));
    return null;
  }
}

function copyButton(out: HTMLElement, value: () => Promise<string | null>, needsMp = false): HTMLButtonElement {
  return button("Copy", needsMp ? "btn-copy btn-copy-mp" : "btn-copy", () => {
    if (!alive()) return;
    void value().then((v) => {
      if (v !== null && alive()) void copy(out, v);
    });
  });
}

/** SHA-256 (hex) of a copied value: what the page keeps to recognise its own copy later. */
async function digestOf(v: string): Promise<string> {
  const d = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v)));
  return Array.from(d, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Writes the value to the clipboard, then clears it after 30 s (D22) if this is still the page's
 * newest copy, the page has focus, and (when the page may read the clipboard) the value is still there.
 * Best effort: a page can't clear the clipboard without focus, and a reload or closed tab can't
 * clear it at all. The page keeps only the value's SHA-256 for those 30 s, not the value.
 */
async function copy(out: HTMLElement, value: string, clear = true, ttl: number = CLIPBOARD_CLEAR_MS): Promise<boolean> {
  const l = live;
  // Never after the session started ending: its clipboard clear has run (review L5).
  if (l === null || l.ending) return false;
  try {
    await navigator.clipboard.writeText(value);
  } catch {
    out.replaceChildren(message("attention", errorText("clipboard").text));
    return false;
  }
  if (!clear) {
    // A plain (non-Secret) paste: not cleared (paste.md §1: only Secret copies are), and a newer copy
    // replaces whatever the page meant to clear.
    l.copyId++;
    l.copied = null;
    const done = message("safe", "Copied.");
    done.classList.add("msg-small");
    out.replaceChildren(done);
    setTimeout(() => {
      if (out.contains(done)) out.replaceChildren();
    }, 4000);
    return true;
  }
  const id = ++l.copyId;
  const at = Date.now();
  const digest = await digestOf(value);
  if (id === l.copyId) l.copied = { digest, at, ttl };
  const note = message("safe", copiedNote(ttl));
  note.classList.add("msg-small");
  out.replaceChildren(note);
  setTimeout(() => {
    if (out.contains(note)) out.replaceChildren();
  }, 4000);
  setTimeout(clipboardCheck, ttl);
  return true;
}

/** The 30 s timer, focus back, visible again: clear the clipboard if it's time and still ours. */
function clipboardCheck(): void {
  const l = live;
  if (l !== null && !l.ending && l.copied !== null) void clearIfOurs(l, false);
}

/**
 * Applies `clipboardStep` to the page's copy record: clears the clipboard when it's time, the page has
 * focus and (when the page may read it) the clipboard still holds the copy; the record goes once the
 * clear succeeded or the clipboard holds something else, and stays otherwise (the next focus retries).
 */
async function clearIfOurs(l: Live, ending: boolean): Promise<void> {
  const record = l.copied;
  if (record === null) return;
  let current: string | undefined;
  try {
    const p = await navigator.permissions.query({ name: "clipboard-read" as PermissionName });
    if (p.state === "granted" && document.hasFocus()) current = await digestOf(await navigator.clipboard.readText());
  } catch {
    current = undefined;
  }
  if (l.copied !== record) return; // a newer copy meanwhile: its own record decides
  const step = clipboardStep({ record, now: Date.now(), ending, hasFocus: document.hasFocus(), current });
  if (step === "forget") {
    l.copied = null;
    return;
  }
  if (step === "wait") return;
  try {
    await navigator.clipboard.writeText("");
    if (l.copied === record) l.copied = null;
  } catch {
    // Not allowed right now (focus lost meanwhile): kept for the next focus.
  }
}

// ---- leaving the page ------------------------------------------------------------------------------

/**
 * Leaving the page (closing the tab, navigating away, going into the back/forward cache) locks: the
 * keys are dropped in WASM at once and `session/end {lock}` goes out as a keepalive request, which may
 * outlive the page (review V4). A pending enrolment or sign-in is abandoned. Coming back from the
 * back/forward cache reloads, so a frozen page never resumes with an old state.
 */
window.addEventListener("pagehide", () => {
  abandonCeremony();
  const l = live;
  if (l === null || l.ending) return;
  l.ending = true;
  for (const t of l.timers) clearInterval(t);
  stopPaste(l);
  dropDrawnIcons();
  keepalive(true);
  void l.session.lock().catch(() => undefined);
});

// Ctrl+V outside a text field on the Paste page fills its composer (paste.md §4; never sends).
document.addEventListener("paste", (ev) => {
  const l = live;
  if (l !== null && !l.ending && l.tab === "paste" && l.paste !== null && alive()) l.paste.pasteIntoComposer(ev);
});

window.addEventListener("pageshow", (ev) => {
  if (ev.persisted) window.location.reload();
});

// ---- start ---------------------------------------------------------------------------------------

async function main(): Promise<void> {
  const reason = takeReason();
  // "Forget this browser" in another tab: this tab's device is revoked and its data deleted.
  device.whenForgotten(() => {
    if (live !== null) void endSession("forgotten");
    else {
      setReason("forgotten");
      window.location.reload();
    }
  });
  // The sign-in page in the account's last theme, before the WASM loads (that takes a second or
  // more, and a lock reloads the page: owner report 2026-11-19, graphite until then). A cached value
  // is untrusted: `themeId` takes exactly "signal", "kreatura" or "graphite", like the WASM's `themeFromCache`.
  try {
    applyTheme(themeId(await device.loadTheme()));
  } catch {
    // No database (never used here, storage blocked): graphite.
  }
  app.replaceChildren(el("main", "signin"));
  try {
    await init({ module_or_path: fetch(__WASM_PATH__, { integrity: __WASM_SRI__, credentials: "same-origin" }) });
  } catch {
    const m = el("main", "signin");
    const col = el("div", "col");
    col.append(intro("web viewer", "Password Vault"), message("danger", "The viewer couldn't start. Reload the page."));
    m.append(col);
    app.replaceChildren(m);
    return;
  }
  let stored: Stored;
  try {
    stored = await loadStored();
  } catch {
    stored = { state: null, key: null };
    showSignIn(stored, { note: message("danger", errorText("storage").text) });
    return;
  }
  showSignIn(stored, { reason });
}

void main();
