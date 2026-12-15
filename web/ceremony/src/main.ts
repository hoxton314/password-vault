// The /ceremony page (api.md §4.5): the WebAuthn step of a handoff (Android Auth Tab / Custom Tab,
// iOS fallback sheet). It reads the ceremony id from the URL fragment, shows what is asked (kind,
// device, platform, device fingerprint), runs navigator.credentials.create/get on a tap, posts the
// answer and returns to the app with pvault-auth://ceremony-done?id=<id>.
//
// Under the server's CSP (api.md §1.10: no inline script or style, `require-trusted-types-for
// 'script'`): DOM is built with createElement(NS) + textContent only, never innerHTML, and styled with
// classes only (never `style`; style-src 'self' has no 'unsafe-inline'). No storage, no
// cookies (fetch credentials "omit"), no logging, nothing from another origin. The page never asks
// for the master password and holds no secret; the id is not a bearer credential (§4.5).

import {
  type Ceremony,
  afterSuccess,
  b64urlEncode,
  apiErrorText,
  callbackUrl,
  clockTime,
  creationOptionsFromJSON,
  credentialToJSON,
  type CredentialLike,
  describe,
  isRegistration,
  ownRegistration,
  parseApiError,
  parseCeremony,
  parseFragment,
  parseRegistered,
  platformLabel,
  type Registered,
  requestOptionsFromJSON,
  webauthnErrorText,
} from "./logic.js";
import { applyCachedTheme } from "./theme.js";

declare const __PVAULT_CLIENT__: string;

/** api.md §1.4: the web bundle's page; `web/<workspace version>`. */
const CLIENT = __PVAULT_CLIENT__;

const root = document.getElementById("app") as HTMLElement;

// ---- DOM helpers (textContent only) -------------------------------------------------------------

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls !== undefined) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function show(...nodes: Node[]): void {
  root.replaceChildren(...nodes);
}

/** One fact of a card: `<div class="fact"><dt>label</dt><dd>value</dd></div>` (a div is a valid
 *  `dl` child; the dd's previous sibling stays its dt). */
function row(dl: HTMLElement, label: string, value: string, cls?: string): void {
  const r = el("div", cls === "fp" ? "fact fact-fp" : "fact");
  r.append(el("dt", undefined, label), el("dd", cls, value));
  dl.append(r);
}

// ---- icons (System C v2, from the board; SVG elements built with the DOM, decorative) -----------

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
  attention: (): SVGSVGElement =>
    svg("msg-icon", "0 0 16 16", [
      ["path", { d: "M8 1.5 15.5 14.5H.5Z", class: "ic-attention" }],
      ["rect", { x: "7.2", y: "6", width: "1.6", height: "4.5", class: "ic-attention-mark" }],
      ["rect", { x: "7.2", y: "11.5", width: "1.6", height: "1.6", class: "ic-attention-mark" }],
    ]),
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
  key: (): SVGSVGElement =>
    svg(
      "btn-icon",
      "0 0 20 20",
      [["path", { d: "M5.75 2.75h8.5v10h-8.5ZM7.5 12.75v4.5h5v-4.5M10 8.75a1.75 1.75 0 1 0 0-3.5 1.75 1.75 0 0 0 0 3.5Z" }]],
      { fill: "none", stroke: "currentColor", "stroke-width": "1.7", "stroke-linecap": "round", "stroke-linejoin": "round" },
    ),
};

/**
 * A message box. `danger` and `attention` are errors (role alert: danger when the ceremony is
 * refused, gone or must not be confirmed; attention when it can be retried or started again);
 * `safe` a success, `progress` a step in flight (role status). The text sits in `.msg-text`.
 */
type Tone = "danger" | "attention" | "safe" | "progress";

function message(tone: Tone, text: string): HTMLElement {
  const p = el("p", `msg msg-${tone}`);
  p.setAttribute("role", tone === "danger" || tone === "attention" ? "alert" : "status");
  const icon = tone === "progress" ? ICONS.spinner() : ICONS[tone]();
  p.append(icon, el("span", "msg-text", text));
  return p;
}

function setMessageText(m: HTMLElement, text: string): void {
  const t = m.querySelector(".msg-text");
  if (t !== null) t.textContent = text;
}

function button(text: string, onClick: () => void, primary = true, icon?: SVGSVGElement): HTMLButtonElement {
  const b = el("button", primary ? "btn btn-primary" : "btn");
  if (icon !== undefined) b.append(icon);
  b.append(text);
  b.type = "button";
  b.addEventListener("click", onClick);
  return b;
}

// ---- server calls --------------------------------------------------------------------------------

class ApiFailure extends Error {
  constructor(
    readonly text: string,
    readonly final: boolean,
    /** HTTP status, 0 = no answer. Only picks the box's colour (`toneOf`). */
    readonly status = 0,
  ) {
    super(text);
  }
}

/** Danger for a refused answer (422) and a gone ceremony (410: expired, or answered, maybe by
 *  someone else); attention for the rest (start again / try again). */
function toneOf(e: ApiFailure): "danger" | "attention" {
  return e.status === 410 || e.status === 422 ? "danger" : "attention";
}

async function api(method: "GET" | "POST", id: string, body?: unknown): Promise<unknown> {
  const headers: Record<string, string> = { Accept: "application/json", "Pvault-Client": CLIENT };
  const init: RequestInit = { method, headers, credentials: "omit", cache: "no-store", referrerPolicy: "no-referrer", redirect: "error" };
  if (method === "POST") {
    headers["Content-Type"] = "application/json";
    headers["Pvault-Csrf"] = "1";
    init.body = JSON.stringify(body);
  }
  let res: Response;
  try {
    res = await fetch(`/v1/ceremonies/${id}`, init);
  } catch {
    throw new ApiFailure("Could not reach Password Vault. Check that Tailscale is connected, then try again.", false);
  }
  let json: unknown = null;
  try {
    json = await res.json();
  } catch {
    json = null;
  }
  if (!res.ok) {
    const e = apiErrorText(parseApiError(res.status, json));
    throw new ApiFailure(e.text, e.final, res.status);
  }
  return json;
}

// ---- WebAuthn ------------------------------------------------------------------------------------

type PKCStatic = typeof PublicKeyCredential & {
  parseCreationOptionsFromJSON?: (o: unknown) => PublicKeyCredentialCreationOptions;
  parseRequestOptionsFromJSON?: (o: unknown) => PublicKeyCredentialRequestOptions;
};

/** The credential's `toJSON()` form, plus its id (base64url of `rawId`) for the "who answered" check. */
async function runWebAuthn(c: Ceremony): Promise<{ json: Record<string, unknown>; id: string }> {
  const PKC = window.PublicKeyCredential as PKCStatic | undefined;
  if (PKC === undefined || navigator.credentials === undefined) {
    throw new DOMException("no WebAuthn", "NotSupportedError");
  }
  let cred: Credential | null;
  if (isRegistration(c.kind)) {
    const publicKey =
      typeof PKC.parseCreationOptionsFromJSON === "function"
        ? PKC.parseCreationOptionsFromJSON(c.options)
        : creationOptionsFromJSON(c.options);
    cred = await navigator.credentials.create({ publicKey });
  } else {
    const publicKey =
      typeof PKC.parseRequestOptionsFromJSON === "function" ? PKC.parseRequestOptionsFromJSON(c.options) : requestOptionsFromJSON(c.options);
    cred = await navigator.credentials.get({ publicKey });
  }
  if (cred === null) throw new DOMException("no credential", "NotAllowedError");
  const pkc = cred as PublicKeyCredential & { toJSON?: () => unknown };
  // The id comes from the credential object itself, never from the JSON sent to the server.
  const id = b64urlEncode(new Uint8Array(pkc.rawId));
  const json = typeof pkc.toJSON === "function" ? (pkc.toJSON() as Record<string, unknown>) : credentialToJSON(pkc as unknown as CredentialLike);
  return { json, id };
}

// ---- views ---------------------------------------------------------------------------------------

/** The enrolment's compare instruction: a plain line on the board, announced as before. */
function note(text: string): HTMLElement {
  const p = el("p", "note", text);
  p.setAttribute("role", "status");
  return p;
}

/** The small mono line above the heading (board 15.1). */
const EYEBROWS: Readonly<Record<Ceremony["kind"], string>> = {
  enrol: "enrol a device",
  stepup: "confirm it’s you",
  login: "confirm it’s you",
  key_add: "add a security key",
  signup_register: "add a security key",
};

/** Eyebrow + heading (+ lead line): the board's title block. `stopped` = the ceremony can't go on. */
function intro(eyebrow: string | null, title: string, lead?: string, stopped?: "danger" | "attention"): HTMLElement {
  const box = el("div", "intro");
  if (eyebrow !== null) box.append(el("span", stopped !== undefined ? `eyebrow eyebrow-${stopped}` : "eyebrow", eyebrow));
  box.append(el("h1", undefined, title));
  // The lead names the step-up purpose, which comes from the server: isolated (`.what`).
  if (lead !== undefined) box.append(el("p", "what", lead));
  return box;
}

const STOPPED = "ceremony · stopped";

function header(c: Ceremony, stopped?: "danger" | "attention"): HTMLElement[] {
  const d = describe(c);
  const dl = el("dl", c.kind === "enrol" && c.fingerprint !== null ? "facts facts-compare" : "facts");
  // Server-provided text is isolated (`.facts dd`, `.what`: unicode-bidi: isolate), so a name with
  // bidi controls (U+202E …) can't reorder its own row or the ones around it (review P78G-3).
  if (c.deviceName !== null) row(dl, "Device", c.deviceName);
  row(dl, "Platform", platformLabel(c.platform));
  if (c.fingerprint !== null) row(dl, "Device fingerprint", c.fingerprint, "fp");
  row(dl, "Valid until", clockTime(c.expiresAt));
  const out: HTMLElement[] = [intro(stopped !== undefined ? STOPPED : EYEBROWS[c.kind], d.title, d.what, stopped), dl];
  if (c.kind === "enrol" && c.fingerprint !== null) {
    out.push(
      note(
        "Check that this fingerprint is the one the app shows. If it isn't, or you didn't just start this in the app, stop and close this page.",
      ),
    );
  }
  return out;
}

function registeredFacts(r: Registered): HTMLElement {
  const dl = el("dl", "facts facts-key");
  row(dl, "Security key", r.model !== "" ? r.model : "unknown model");
  row(dl, "Key fingerprint", r.credentialFingerprint, "fp");
  return dl;
}

function backButton(id: string, primary = true): HTMLButtonElement {
  return button("Back to the app", () => goBack(id), primary);
}

function goBack(id: string): void {
  // A plain navigation to the custom scheme: the Auth Tab / ASWebAuthenticationSession catches it,
  // a Custom Tab hands it to the app. Not a Trusted Types sink (not a javascript: URL).
  window.location.href = callbackUrl(id);
}

function fatal(text: string): void {
  show(intro(STOPPED, "Password Vault", undefined, "attention"), message("attention", text), el("p", "hint", "You can close this page."));
}

/** The "don't confirm" stop for a registration (TM-R53): no key facts, no way back to the app. */
const DONT_CONFIRM = "Don't confirm a key in the app for this request; start again.";

function ready(id: string, c: Ceremony, note?: HTMLElement): void {
  if (c.satisfied && isRegistration(c.kind)) {
    // Review P78G-1: this page didn't answer it, so it can't know whose key did (api.md §4.5 "Who
    // answered a registration"). `registered` is never shown, and there is no "Back to the app":
    // the app, returning without the callback, stops too.
    show(
      ...header(c, "danger"),
      message("danger", "This request was already answered by a security key. Don't confirm any key in the app; start again there."),
      el("p", "hint", "You can close this page."),
    );
    return;
  }
  if (c.satisfied) {
    show(...header(c), message("safe", "This request was already answered."), backButton(id, false));
    return;
  }
  const start = button("Use security key", () => void answer(id, c, start), true, ICONS.key());
  const nodes: HTMLElement[] = [...header(c)];
  if (note !== undefined) nodes.push(note);
  nodes.push(start, el("p", "hint", "Insert or tap your YubiKey when the browser asks, enter its PIN, then touch it."));
  show(...nodes);
}

async function answer(id: string, c: Ceremony, start: HTMLButtonElement): Promise<void> {
  start.disabled = true;
  const status = message("progress", "Waiting for your security key…");
  start.after(status);
  let credential: Record<string, unknown>;
  let credentialId: string;
  try {
    ({ json: credential, id: credentialId } = await runWebAuthn(c));
  } catch (e) {
    const name = e instanceof DOMException ? e.name : "";
    ready(id, c, message("attention", webauthnErrorText(name, isRegistration(c.kind))));
    return;
  }
  setMessageText(status, "Checking with Password Vault…");
  let result: unknown;
  try {
    result = await api("POST", id, { credential });
  } catch (e) {
    if (e instanceof ApiFailure && !e.final) {
      ready(id, c, message(toneOf(e), e.text));
    } else {
      const text = e instanceof ApiFailure ? e.text : "Something went wrong. Start again in the app.";
      const tone: "danger" | "attention" = e instanceof ApiFailure ? toneOf(e) : "attention";
      // Review P78G-2: for a registration a final refusal (410 above all) may mean another key
      // answered, or that this page's own answer got through and its response was lost.
      const after = isRegistration(c.kind)
        ? [message("danger", DONT_CONFIRM), el("p", "hint", "This page didn't register a key. You can close it.")]
        : [el("p", "hint", "You can close this page.")];
      show(...header(c, isRegistration(c.kind) ? "danger" : tone), message(tone, text), ...after);
    }
    return;
  }
  done(id, c, result, credentialId);
}

function done(id: string, c: Ceremony, result: unknown, credentialId: string): void {
  if (afterSuccess(c.kind) === "confirm") {
    const nodes: HTMLElement[] = [intro(EYEBROWS[c.kind], describe(c).title)];
    const registered = typeof result === "object" && result !== null ? parseRegistered((result as Record<string, unknown>)["registered"]) : null;
    // Review P78G-1: only the key this page's own create() returned is shown for comparison.
    const own = ownRegistration(registered, credentialId);
    if (own === null) {
      nodes[0] = intro(STOPPED, describe(c).title, undefined, "danger");
      nodes.push(
        message("danger", `The server didn't confirm the key you touched. ${DONT_CONFIRM}`),
        el("p", "hint", "You can close this page."),
      );
      show(...nodes);
      return;
    }
    nodes.push(
      message("safe", "Your security key was registered."),
      registeredFacts(own),
      el(
        "p",
        "hint",
        "The app will show a security key and a key fingerprint. Continue there only if they match these. Return with the button below: closing this page stops the request in the app.",
      ),
      backButton(id),
    );
    show(...nodes);
    return;
  }
  // An assertion: the page goes back at once. It can't know what the app does with the answer (an
  // enrolment is only finished by the app), so the heading stays neutral: "Key check done".
  const box = el("p", "msg msg-safe");
  box.setAttribute("role", "status");
  const text = el("span", "msg-text");
  text.append(el("b", undefined, "Done."), " Returning to the app…");
  box.append(ICONS.safe(), text, ICONS.spinner());
  show(intro(EYEBROWS[c.kind], "Key check done"), box, backButton(id, false));
  goBack(id);
}

async function main(): Promise<void> {
  // The account's theme, if the viewer cached one on this origin (theme.ts); never from the URL.
  void applyCachedTheme();
  // The header names the server this page came from (board 15.1), never a value from the ceremony.
  const host = document.getElementById("host");
  if (host !== null) host.textContent = window.location.host;
  const id = parseFragment(window.location.hash);
  // Owner note (review F): the id leaves the address bar and the history entry at once; it stays
  // in memory for the POST and the callback. A reload then lands on "no longer valid" below.
  // replaceState doesn't fire `hashchange`.
  if (window.location.hash !== "") {
    try {
      history.replaceState(null, "", window.location.pathname);
    } catch {
      // best effort
    }
  }
  if (id === null) {
    fatal("This link is no longer valid, or is incomplete or broken. Start again in the app.");
    return;
  }
  show(intro(null, "Password Vault"), message("progress", "Loading…"));
  let c: Ceremony | null;
  try {
    c = parseCeremony(await api("GET", id));
  } catch (e) {
    fatal(e instanceof ApiFailure ? e.text : "Something went wrong. Start again in the app.");
    return;
  }
  if (c === null) {
    fatal("Password Vault sent something this page doesn't understand. Reload the page.");
    return;
  }
  ready(id, c);
}

// A new id in the same tab (only the fragment changed: no reload by itself) starts from scratch, so
// nothing of the previous ceremony can answer or redirect for the new one.
window.addEventListener("hashchange", () => window.location.reload());

void main();
