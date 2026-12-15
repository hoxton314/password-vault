// Setup tab (pages/setup.html): enrols this browser as an `extension` device (BRIEF-P4 decision 1,
// api.md §4.4): username + device name + master password → the device fingerprint is shown → one
// YubiKey assertion with `navigator.credentials.get` in this tab (RP ID vault.example.com, claimed
// through the host permission) → finish. Never in page-embedded UI (DC-7). Screens follow design v3
// board 14 E-Setup (docs/DESIGN-IMPLEMENTATION.md, "Extension (board 14) / Setup tab").
//
// Keyless account (crypto §26.4, IP-8): no YubiKey step. The server answers enrol/begin with an
// approval: this page shows its code (here only) and the fingerprint, and polls every 2 s until a
// signed-in native device approved it (the code typed there), then finishes. The extension never
// approves anything itself.

import { request } from "../shared/client.js";
import { el, errorText, securityKeyErrorText } from "../shared/dom.js";
import { FRESH_DEVICE_CHECK, type FirstHead, headFacts, parseFirstHead } from "../shared/first-head.js";
import { MAX, parseStateView, secretBytes, wipeBytes } from "../shared/messages.js";
import { isObj, isStr } from "../shared/validate.js";
import { showChoice, showPaired, startPairing } from "./pairing.js";
import { actions, banner, closeTabButton, mmss, nextSteps, primary, progress, show, tick } from "./setup-ui.js";
import { APPROVAL_POLL_MS, CHECK_ADDRESS_THERE, TYPE_CODE_HERE, approvalEndedText, parseApproval, reenrolLead, type Approval } from "./approval.js";
import { assertionToJSON, parseCeremony, requestOptionsFromJSON, type AssertionLike, type RequestOptionsJSON } from "../shared/webauthn-json.js";

const root = document.getElementById("root")!;

function defaultDeviceName(): string {
  const ua = navigator.userAgent;
  const browser = /\bEdg\//.test(ua) ? "Edge" : "Chrome";
  const os = /Windows/.test(ua) ? "Windows" : /Mac OS X|Macintosh/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "ChromeOS" : /Linux/.test(ua) ? "Linux" : "this computer";
  return `${browser} on ${os}`;
}

/** An error line under a form or a step (danger banner, `role=alert`). */
function errorLine(text: string): HTMLDivElement {
  return banner("dng", text, { testid: "setup-error" });
}

function field(id: string, label: string, input: HTMLInputElement): HTMLDivElement {
  input.id = id;
  return el("div", { class: "c-field" }, el("label", { class: "c-field-l", text: label, attrs: { for: id } }), input);
}

async function start(): Promise<void> {
  const r = await request({ type: "state.get" });
  const v = r.ok ? parseStateView(r.result) : null;
  if (!v) {
    show(root, { eyebrow: "set up", title: "Set up this browser", tone: "dng" }, errorLine(errorText(r.ok ? "bad_reply" : r.error)));
    return;
  }
  // D65B-2: the desktop app said it doesn't know this browser; the owner chose "Pair again".
  if (v.mode === "paired" && v.desktopLink === "not_recognised" && location.hash === "#pair") {
    startPairing({ root, back: null, switching: false, again: true });
    return;
  }
  // D65: paired with the desktop app already.
  if (v.mode === "paired") {
    showPaired(root, v.pairedLabel ?? "", false);
    return;
  }
  // D65: an enrolled standalone browser switching to the desktop app (popup "Switch to the desktop app").
  if (v.state !== "no_device" && location.hash === "#pair") {
    startPairing({ root, back: null, switching: true });
    return;
  }
  // P4B-1: after `reenrol_required` the same form sets this browser up again; the worker passes the
  // stored device state to the enrolment, so the remembered KDF record and high-water marks carry over.
  if (v.state !== "no_device" && !(v.state === "locked" && v.reenrol)) {
    show(
      root,
      { eyebrow: "set up on its own", title: "This browser is already set up", lead: "Unlock it from the toolbar button.", testid: "setup-already" },
      nextSteps(),
      actions(closeTabButton()),
    );
    return;
  }
  again = v.state === "locked";
  if (again) {
    const k = await request({ type: "build.keyless" });
    keylessBuild = k.ok && isObj(k.result) && typeof k.result["keyless"] === "boolean" ? k.result["keyless"] : null;
    showForm();
    return;
  }
  // D65 first run: when the desktop app answers protocol 2, pairing is the recommended option.
  const p = await request({ type: "native.probe" });
  const desktop = p.ok && isObj(p.result) ? p.result["desktop"] : "none";
  // A v2 host without the desktop app running: the choice all the same (not marked recommended);
  // pairing then says "Start the desktop app" (desktop_not_running).
  if (desktop === "v2" || desktop === "not_running") {
    const choice = (): void => showChoice(root, () => showForm(), desktop === "v2");
    // The popup's "Use the desktop app on this computer" card opens #pair: start the pairing at once,
    // as the re-pair paths above do, with the first-run choice as the way back ("Choose another way").
    if (location.hash === "#pair") startPairing({ root, back: choice, switching: false });
    else choice();
  }
  else showForm(desktop === "outdated" ? "The desktop app on this computer is too old to pair with. Update it to set up from it, or continue here." : null);
}

let again = false;
/** This build allows keyless mode (asked once at start; null until known or when the answer failed). */
let keylessBuild: boolean | null = null;


function showForm(note: string | null = null): void {
  const username = el("input", { class: "c-input", attrs: { type: "text", autocomplete: "username", maxlength: String(MAX.username), required: "", "data-testid": "username" } });
  const device = el("input", { class: "c-input", attrs: { type: "text", maxlength: String(MAX.deviceName), required: "", "data-testid": "device-name" } });
  device.value = defaultDeviceName();
  const mp = el("input", {
    class: "c-input secret",
    attrs: { type: "password", autocomplete: "current-password", maxlength: String(MAX.mp), required: "", "data-testid": "mp" },
  });
  const msg = el("div");
  const submit = primary("Continue", "Enter", { type: "submit", "data-testid": "continue" });
  const form = el(
    "form",
    { class: "su-form" },
    field("su-username", "Username", username),
    field("su-device", "Name for this browser", device),
    field("su-mp", "Master password", mp),
    submit,
    msg,
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const pw = mp.value;
    mp.value = "";
    submit.disabled = true;
    msg.replaceChildren(progress("Checking your master password… (this takes a few seconds)"));
    const mpBytes = secretBytes(pw);
    const sent = request({ type: "enrol.begin", username: username.value.trim(), deviceName: device.value.trim(), mp: mpBytes });
    wipeBytes(mpBytes);
    void sent.then((r) => {
      submit.disabled = false;
      if (!r.ok) {
        msg.replaceChildren(errorLine(errorText(r.error)));
        return;
      }
      if (!isObj(r.result) || !isStr(r.result["fingerprint"], 128) || !isStr(r.result["ceremonyJson"], 65536)) {
        msg.replaceChildren(errorLine(errorText("bad_reply")));
        return;
      }
      // Keyless account: an approval instead of a ceremony.
      const aj = r.result["approvalJson"];
      if (aj !== undefined && aj !== null) {
        const a = isStr(aj, 4096, 2) ? parseApproval(aj) : null;
        if (!a) {
          void request({ type: "enrol.cancel" });
          msg.replaceChildren(errorLine(errorText("bad_reply")));
          return;
        }
        showApprovalStep(a, device.value.trim());
        return;
      }
      showKeyStep(r.result["fingerprint"], r.result["ceremonyJson"], device.value.trim());
    });
  });
  show(
    root,
    again
      ? {
          eyebrow: "set up again · 1 of 2",
          title: "Set up this browser again",
          lead: reenrolLead(keylessBuild),
          testid: "setup-account",
        }
      : { eyebrow: "set up on its own · 1 of 2", title: "Your account", lead: "This browser becomes its own device, like a new phone.", testid: "setup-account" },
    note ? banner("att", note, { testid: "desktop-outdated", role: "note" }) : null,
    form,
  );
  username.focus();
}

function toRequestOptions(o: RequestOptionsJSON): PublicKeyCredentialRequestOptions {
  const parse = (PublicKeyCredential as unknown as { parseRequestOptionsFromJSON?: (j: unknown) => PublicKeyCredentialRequestOptions })
    .parseRequestOptionsFromJSON;
  return typeof parse === "function" ? parse(o) : requestOptionsFromJSON(o);
}

function credentialJson(c: PublicKeyCredential): string {
  const withToJson = c as PublicKeyCredential & { toJSON?: () => unknown };
  return JSON.stringify(typeof withToJson.toJSON === "function" ? withToJson.toJSON() : assertionToJSON(c as unknown as AssertionLike));
}

function showKeyStep(fingerprint: string, ceremonyJson: string, deviceName: string): void {
  const ceremony = parseCeremony(ceremonyJson);
  const msg = el("div", { class: "su-keyhint" });
  const go = primary("Use YubiKey", null, { type: "button", "data-testid": "use-key" });
  const cancel = el("button", { class: "c-btn ghost lg", text: "Cancel", attrs: { type: "button" } });
  cancel.addEventListener("click", () => void request({ type: "enrol.cancel" }).then(() => showForm()));
  go.addEventListener("click", () => {
    if (!ceremony) {
      msg.replaceChildren(errorLine(errorText("bad_ceremony")));
      return;
    }
    go.disabled = true;
    cancel.disabled = true;
    // A hint while the browser's own dialog is up; never a drawn copy of that dialog.
    msg.replaceChildren(
      el("div", { class: "c-dash", attrs: { role: "status", "data-testid": "key-wait-hint" } }, "Waiting for your browser's security key dialog. Enter the key's PIN, then touch it."),
    );
    void (async () => {
      let json: string;
      try {
        const cred = await navigator.credentials.get({ publicKey: toRequestOptions(ceremony.options) });
        if (!(cred instanceof PublicKeyCredential)) throw new Error("no_credential");
        json = credentialJson(cred);
      } catch (e) {
        const name = e instanceof DOMException ? e.name : undefined;
        if (name === "SecurityError") {
          // The browser refused the extension's RP-ID claim: no retry here can work (api.md §4.5).
          void request({ type: "enrol.cancel" });
          keyStepRefused();
          return;
        }
        go.disabled = false;
        cancel.disabled = false;
        msg.replaceChildren(errorLine(securityKeyErrorText(name)));
        return;
      }
      msg.replaceChildren(progress("Finishing…"));
      const r = await request({ type: "enrol.finish", credentialJson: json });
      if (!r.ok) {
        go.disabled = false;
        cancel.disabled = false;
        msg.replaceChildren(errorLine(errorText(r.error)));
        return;
      }
      showEnrolled(deviceName, firstHeadOf(r.result));
    })();
  });
  show(
    root,
    { eyebrow: `${again ? "set up again" : "set up on its own"} · 2 of 2`, title: "Use your security key", lead: "Your browser shows its own dialog.", testid: "setup-key" },
    el(
      "div",
      { class: "su-fp" },
      el("span", { class: "c-field-l", text: "This browser's device fingerprint" }),
      el("span", { class: "c-well c-secret", text: fingerprint, attrs: { "data-testid": "fingerprint" } }),
      el("p", { class: "su-note", text: "Your other devices will list this browser with this fingerprint. Then confirm with one of your YubiKeys." }),
    ),
    actions(go, cancel),
    msg,
  );
  go.focus();
}

/**
 * Keyless account (crypto §26.4): the code to type on a signed-in device (shown here only), this
 * browser's fingerprint, the time left; polls the approval every 2 s and finishes once approved.
 */
function showApprovalStep(a: Approval, deviceName: string): void {
  let over = false;
  const cancel = el("button", { class: "c-btn ghost lg", text: "Cancel", attrs: { type: "button", "data-testid": "approval-cancel" } });
  cancel.addEventListener("click", () => {
    over = true;
    cancel.disabled = true;
    void request({ type: "enrol.cancel", approvalId: a.approvalId }).then(() => showForm());
  });
  const msg = el("div");
  const left = el("span", { attrs: { role: "timer", "data-testid": "approval-expires" } });
  // The code in two groups for reading; the label spells it out for screen readers.
  const [g1, g2] = a.code.split("-") as [string, string];
  const codeEl = el(
    "span",
    { class: "su-code", attrs: { "data-testid": "approval-code", "aria-label": `Approval code ${(g1 + g2).split("").join(" ")}` } },
    el("span", { text: g1 }),
    el("span", { text: g2 }),
  );
  // `replaced`: another setup tab started its own enrolment, which must stay open (no cancel).
  const stop = (text: string, replaced = false): void => {
    over = true;
    left.textContent = "no longer valid";
    if (!replaced) void request({ type: "enrol.cancel", approvalId: a.approvalId });
    const restart = primary("Start again", null, { type: "button", "data-testid": "approval-again" });
    restart.addEventListener("click", () => showForm());
    msg.replaceChildren(errorLine(text), actions(restart));
    cancel.hidden = true;
  };
  show(
    root,
    {
      eyebrow: `${again ? "set up again" : "set up on its own"} · 2 of 2`,
      title: "Approve this browser from another device",
      lead: "This account has no security keys: a device that is already signed in approves this one.",
      testid: "setup-approval",
    },
    el(
      "div",
      { class: "su-codebox" },
      el("span", { class: "su-codebox-l", text: TYPE_CODE_HERE }),
      codeEl,
      el("span", { class: "su-wait" }, el("span", { class: "c-shape", attrs: { "aria-hidden": "true" } }), "Waiting for the approval · ", left),
    ),
    el(
      "div",
      { class: "su-fp" },
      el("span", { class: "c-field-l", text: "This browser's key, as the server bound it" }),
      el("span", { class: "c-well c-secret", text: a.fingerprint, attrs: { "data-testid": "fingerprint" } }),
      el("p", { class: "su-note", text: "The other device shows this fingerprint next to the request: check that they match." }),
    ),
    el("p", { class: "su-note", text: CHECK_ADDRESS_THERE, attrs: { "data-testid": "approval-check-address" } }),
    el("p", { class: "su-note", text: "Nobody from Password Vault will ever ask you for this code.", attrs: { "data-testid": "approval-never-ask" } }),
    actions(cancel),
    msg,
  );
  tick(() => {
    const sLeft = (a.expiresAt - Date.now()) / 1000;
    if (!over) left.textContent = sLeft > 0 ? `expires in ${mmss(sLeft)}` : "time is up";
    return sLeft > 0 && !over;
  });
  const poll = async (): Promise<void> => {
    if (over) return;
    const r = await request({ type: "enrol.approvalState", approvalId: a.approvalId });
    if (over) return;
    if (!r.ok) {
      // A network hiccup: try again until the code expires; anything else ends the step.
      if (r.error === "transport" && Date.now() < a.expiresAt) {
        setTimeout(() => void poll(), APPROVAL_POLL_MS);
        return;
      }
      stop(errorText(r.error), r.error === "enrolment_replaced");
      return;
    }
    const st = isObj(r.result) && isStr(r.result["state"], 16, 1) ? r.result["state"] : "unknown";
    if (st === "approved") {
      over = true;
      cancel.disabled = true;
      msg.replaceChildren(progress("Approved. Finishing…"));
      const f = await request({ type: "enrol.finishApproved", approvalId: a.approvalId });
      if (!f.ok) {
        cancel.disabled = false;
        stop(errorText(f.error), f.error === "enrolment_replaced");
        return;
      }
      showEnrolled(deviceName, firstHeadOf(f.result));
      return;
    }
    const ended = approvalEndedText(st);
    if (ended !== null) {
      stop(ended);
      return;
    }
    if (Date.now() >= a.expiresAt) {
      stop(approvalEndedText("expired")!);
      return;
    }
    setTimeout(() => void poll(), APPROVAL_POLL_MS);
  };
  setTimeout(() => void poll(), APPROVAL_POLL_MS);
}

/** `navigator.credentials.get` failed with SecurityError (existing text, securityKeyErrorText). */
function keyStepRefused(): void {
  const back = el("button", { class: "c-btn ghost lg", text: "Choose another way", attrs: { type: "button", "data-testid": "setup-back" } });
  back.addEventListener("click", () => {
    location.hash = "";
    void start();
  });
  show(
    root,
    { eyebrow: "stopped", title: "Setup didn't finish", lead: "Nothing was set up on this browser.", tone: "dng", testid: "setup-key-refused" },
    banner("dng", securityKeyErrorText("SecurityError"), { testid: "setup-error" }),
    actions(back),
  );
}

/** The head in an `enrol.finish` / `enrol.finishApproved` reply, or null. */
function firstHeadOf(result: unknown): FirstHead | null {
  return isObj(result) ? parseFirstHead(result["firstHead"]) : null;
}

/**
 * Crypto §5.3 (D105 (h)): what the server served this fresh device as the account's newest state, for
 * the user to compare with what they remember. Nothing when there is no head.
 */
function servedHead(h: FirstHead | null): HTMLDivElement | null {
  if (!h) return null;
  return el(
    "div",
    { class: "su-head1", attrs: { "data-testid": "setup-first-head" } },
    el("p", { class: "su-note", text: FRESH_DEVICE_CHECK }),
    el("dl", { class: "su-facts" }, ...headFacts(h).flatMap(([label, value]) => [el("dt", { text: label }), el("dd", { class: "c-mono", text: value })])),
  );
}

function showEnrolled(deviceName: string, head: FirstHead | null): void {
  show(
    root,
    { eyebrow: again ? "set up again" : "set up on its own", title: "This browser is ready", lead: "It unlocks with your master password.", testid: "setup-done" },
    banner("safe", `Enrolled as “${deviceName}” · listed with your devices on your other devices`),
    servedHead(head),
    nextSteps(),
    actions(closeTabButton()),
  );
}

void start();
