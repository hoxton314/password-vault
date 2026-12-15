// The rotation side panel (Phase 6; docs/PHASE6-UI-HANDOFF.md "Extension", board 19's card on the
// extension side; lead decisions Q1/Q2: no board of its own, follows 19). An extension page: the D24
// master password (standalone) and a typed password (Q8) may be typed here, never in the page (DC-7).
//
// One card for the active tab's rotation: title, host, username (mono), the category badge, and four
// steps with the current one highlighted: 1 Open the change-password page (the plan's steps, "This is
// the page", "Remember this page" for steps 3–5), 2 Generate (presets and "Type a password instead"
// after a policy refusal), 3 Fill and submit (one click, M1), 4 Confirm it worked (outcomes, verify).
// Standalone also shows "Up next" (Q2 b). Everything is built with createElement/textContent; the new
// password never reaches this page (rule 3), only its length and strength.

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { markSvg } from "../shared/mark.js";
import { type PageRequest, type Reply, secretBytes, wipeBytes } from "../shared/messages.js";
import { PRESETS } from "../shared/rotation-presets.js";
import { type ClosedReason, type PanelView, type RotationCandidateView, type RotationCurrent, type Snooze, type Works, offersLearnUrl, stepUrl } from "../shared/rotation-types.js";
import { isObj } from "../shared/validate.js";
import {
  BOTH_KEPT,
  CONFIRM_DESKTOP,
  FILL_NEW,
  NEVER_SUBMITTED,
  OTHER_HOST_WARNING,
  RETYPE,
  TYPE_INSTEAD,
  UNCONFIRMED_BANNER,
  VERIFY_HINT,
  WEAK_TEXT,
  categoryLabel,
  isPolicyError,
  openHostText,
  rotationErrorText,
  stepKindLabel,
  suggestionText,
} from "./text.js";

const root = document.getElementById("root")!;
const POLL_MS = 1_500;

let view: PanelView | null = null;
let lastJson = "";
/** Per item: what the panel shows beyond the worker's view (messages, open sub-forms). */
interface Local {
  opened: number | null;
  learnWarn: boolean | null;
  generateError: string | null;
  typing: boolean;
  typedResult: RotationCandidateView | null;
  message: { text: string; tone: "muted" | "danger" | "att" } | null;
  busy: string | null;
  menu: "skip" | "closed" | null;
}
const locals = new Map<string, Local>();
/**
 * A D24 re-auth asked by the vault (standalone): the request to run again after the MP, or null for a
 * request that carried a secret (P6E-1: its bytes were wiped once posted; the owner types it again).
 */
let reauthFor: { vaultId: string; itemId: string; retry: PageRequest | null } | null = null;
/** Requests that carry a secret: never kept for a retry (P6E-1). */
const SECRET_BEARING = new Set<string>(["rotation.saveTyped"]);
let upNext: Array<{ vault_id: string; item_id: string; title: string; host: string | null; why: string | null }> | null = null;
let upNextError: string | null = null;

function local(c: RotationCurrent): Local {
  const k = `${c.vault_id}/${c.item_id}`;
  let l = locals.get(k);
  if (!l) {
    l = { opened: null, learnWarn: null, generateError: null, typing: false, typedResult: null, message: null, busy: null, menu: null };
    locals.set(k, l);
  }
  return l;
}

function btn(text: string, testid: string, onClick: () => void, kind: "pri" | "sec" | "ghost" | "quiet" = "sec", extra: Record<string, string> = {}): HTMLButtonElement {
  const cls = kind === "sec" ? "c-btn sm" : `c-btn sm ${kind}`;
  return el("button", { class: cls, text, attrs: { type: "button", "data-testid": testid, ...extra }, on: { click: onClick } });
}

function note(text: string, tone: "muted" | "danger" | "att" = "muted", testid?: string): HTMLElement {
  return el("p", { class: `c-hint sp-note ${tone === "danger" ? "dng" : tone === "att" ? "att" : ""}`, text, attrs: testid ? { "data-testid": testid, role: tone === "danger" ? "alert" : "status" } : {} });
}

function shape(kind: "att" | "dng" | "safe"): HTMLElement {
  return el("span", { class: `c-shape ${kind}`, attrs: { "aria-hidden": "true" } });
}

// ---------------------------------------------------------------------------------------------------
// Requests (with the D24 handling of rule 6)

/** The kinds that may ask for the master password (D24): paired, the desktop app's prompt. */
const PROMPTING = new Set(["rotation.fillSubmit", "rotation.saveTyped", "rotation.verifyFill", "rotation.outcome"]);

async function act(c: RotationCurrent, label: string, req: PageRequest): Promise<Reply> {
  const l = local(c);
  l.busy = label;
  l.message = null;
  render();
  // Paired: a sensitive login makes the desktop app ask; say so while waiting (rule 6).
  const prompting = view?.mode === "paired" && PROMPTING.has(req.type);
  const t = prompting
    ? setTimeout(() => {
        l.message = { text: CONFIRM_DESKTOP, tone: "att" };
        render();
      }, 500)
    : undefined;
  const r = await request(req);
  if (t !== undefined) clearTimeout(t);
  l.busy = null;
  l.message = null;
  if (!r.ok && r.error === "reauth_required" && view?.mode === "standalone") {
    // Standalone D24: the item's re-auth grant, the MP typed here (an extension page), then again.
    reauthFor = { vaultId: c.vault_id, itemId: c.item_id, retry: SECRET_BEARING.has(req.type) ? null : req };
  } else if (!r.ok) {
    l.message = { text: rotationErrorText(r.error, c.host), tone: "danger" };
  }
  await refresh(true);
  return r;
}

async function refresh(force = false): Promise<void> {
  const r = await request({ type: "rotation.panel" });
  if (!r.ok || !isObj(r.result)) {
    view = null;
    replace(root, note(errorText(r.ok ? "bad_reply" : r.error), "danger", "rot-error"));
    return;
  }
  const v = r.result as unknown as PanelView;
  const json = JSON.stringify(v);
  if (!force && json === lastJson) return;
  // Never redraw over something being typed (the MP or a typed password).
  const a = document.activeElement;
  if (!force && a instanceof HTMLInputElement && a.value !== "") return;
  lastJson = json;
  view = v;
  if (v.state === "unlocked" && v.mode === "standalone" && upNext === null) void loadUpNext();
  render();
}

async function loadUpNext(): Promise<void> {
  const d = new Date();
  d.setHours(0, 0, 0, 0);
  const r = await request({ type: "rotation.queue", dayStartMs: d.getTime() });
  if (r.ok && isObj(r.result) && Array.isArray(r.result["entries"])) {
    upNext = r.result["entries"] as typeof upNext;
    upNextError = null;
  } else {
    upNext = [];
    upNextError = r.ok ? "bad_reply" : r.error;
  }
  render();
}

// ---------------------------------------------------------------------------------------------------
// Rendering

function render(): void {
  const v = view;
  const head = el(
    "header",
    { class: "sp-head" },
    markSvg({ size: 18, outline: v?.state !== "unlocked" }),
    el("span", { class: "c-label", text: "Rotation" }),
    el("span", { class: "sp-tab c-mono", text: v?.tabHost ?? "No web page", attrs: { "data-testid": "rot-tab-host" } }),
  );
  if (!v) return replace(root, head);
  if (v.state !== "unlocked") {
    return replace(root, head, el("main", { class: "sp-body", attrs: { "data-state": "locked" } }, note("Locked. Unlock from the toolbar button, then come back here.", "muted", "rot-locked")));
  }
  const body: Array<HTMLElement | null> = [];
  if (reauthFor) body.push(reauthForm());
  if (v.current) body.push(card(v, v.current));
  else if (v.waitingHost) body.push(note(openHostText(v.waitingHost), "att", "rot-open-host"));
  else body.push(note("Nothing to rotate on this page.", "muted", "rot-none"));
  if (v.mode === "standalone") body.push(upNextList(v));
  replace(root, head, el("main", { class: "sp-body", attrs: { "data-state": "unlocked", "data-mode": v.mode } }, ...body));
}

function currentStep(v: PanelView, c: RotationCurrent): number {
  if (c.unconfirmed || c.sub_step === "submitted" || c.sub_step === "verifying") return 4;
  if (c.has_candidate) return 3;
  return v.foundStep !== null ? 2 : 1;
}

function card(v: PanelView, c: RotationCurrent): HTMLElement {
  const l = local(c);
  const step = currentStep(v, c);
  const initial = (c.title.trim()[0] ?? "?").toUpperCase();
  const top = el(
    "div",
    { class: "sp-card-top" },
    el("span", { class: "c-av", text: initial, attrs: { "aria-hidden": "true" } }),
    el(
      "div",
      { class: "c-row-text" },
      el("span", { class: "c-row-t", text: c.title, attrs: { "data-testid": "rot-title" } }),
      el("span", { class: "c-row-s", text: [c.username, c.host].filter((x) => x).join(" · "), attrs: { "data-testid": "rot-sub" } }),
    ),
    el("span", { class: "sp-badge", text: categoryLabel(c.category), attrs: { "data-testid": "rot-category" } }),
  );
  const parts: Array<HTMLElement | null> = [top];
  if (c.unconfirmed) {
    parts.push(el("div", { class: "c-ban att", attrs: { "data-testid": "rot-unconfirmed" } }, shape("att"), el("div", { class: "c-ban-body" }, el("span", { class: "c-ban-t", text: UNCONFIRMED_BANNER }))));
  }
  if (!v.onPage && c.host) parts.push(note(openHostText(c.host), "att", "rot-open-host"));
  if (c.subtasks?.totp_seed_exposed) parts.push(note("After the password: re-enrol 2FA, the seed was in the export.", "muted"));
  if (c.subtasks?.notes_review) parts.push(note("After the password: review the note; codes in it leaked too.", "muted"));
  const steps = el(
    "ol",
    { class: "sp-steps" },
    stepItem(1, step, "Open the change-password page", stepOpen(v, c, l)),
    stepItem(2, step, "Generate the new password", stepGenerate(v, c, l)),
    stepItem(3, step, "Fill and submit", stepFill(v, c, l)),
    stepItem(4, step, "Confirm it worked", stepConfirm(v, c, l)),
  );
  parts.push(steps);
  if (l.busy) parts.push(note(l.busy, "muted", "rot-busy"));
  if (l.message) parts.push(note(l.message.text, l.message.tone, "rot-message"));
  return el("section", { class: "c-card sp-card", attrs: { "data-testid": "rot-card", "data-step": String(step), "data-page": v.pageUrl ?? "", "aria-label": `Rotating ${c.title}` } }, ...parts);
}

function stepItem(n: number, current: number, title: string, body: HTMLElement[]): HTMLElement {
  const state = n === current ? "now" : n < current ? "done" : "later";
  return el(
    "li",
    { class: `sp-step ${state}`, attrs: { "data-testid": `rot-step-${n}`, "data-state": state, ...(n === current ? { "aria-current": "step" } : {}) } },
    el("span", { class: "sp-step-n", text: String(n), attrs: { "aria-hidden": "true" } }),
    el("div", { class: "sp-step-b" }, el("span", { class: "sp-step-t", text: title }), ...body),
  );
}

function stepOpen(v: PanelView, c: RotationCurrent, l: Local): HTMLElement[] {
  const rows = c.plan.steps.map((s, i) => {
    const url = stepUrl(s);
    const found = v.foundStep === i;
    const row = el(
      "div",
      { class: "sp-plan", attrs: { "data-testid": `rot-plan-${i}`, "data-kind": s.kind } },
      el(
        "div",
        { class: "c-row-text" },
        el("span", { class: "sp-plan-t", text: stepKindLabel(s.kind) }),
        url ? el("span", { class: "c-row-s", text: url }) : null,
        s.kind === "heuristics" && s.checklist.length ? el("span", { class: "c-hint", text: `Look for: ${s.checklist.join(", ")}` }) : null,
      ),
      el(
        "div",
        { class: "c-hstack" },
        url && /^https:/i.test(url)
          ? btn("Open", `rot-open-${i}`, () => {
              l.opened = i;
              void act(c, "Opening…", { type: "rotation.openStep", vaultId: c.vault_id, itemId: c.item_id, step: i });
            })
          : null,
        (l.opened === i || s.kind === "by_hand" || s.kind === "heuristics") && !found
          ? btn(
              "This is the page",
              `rot-found-${i}`,
              () => {
                // Offered for the page this view shows; the worker refuses it if the tab moved on.
                if (v.pageUrl !== null) void act(c, "Saving…", { type: "rotation.found", vaultId: c.vault_id, itemId: c.item_id, step: i, url: v.pageUrl });
              },
              "ghost",
              v.pageUrl === null ? { disabled: "" } : {},
            )
          : null,
        found ? el("span", { class: "c-chip ok", text: "Found here", attrs: { "data-testid": `rot-found-ok-${i}` } }) : null,
      ),
    );
    return row;
  });
  const out: HTMLElement[] = rows;
  const fs = v.foundStep;
  if (fs !== null && c.plan.steps[fs] && offersLearnUrl(c.plan.steps[fs]!.kind)) {
    out.push(
      el(
        "div",
        { class: "c-hstack" },
        l.learnWarn === null
          ? btn("Remember this page", "rot-learn", () => {
              void (async () => {
                const r = await act(c, "Saving…", { type: "rotation.learnUrl", vaultId: c.vault_id, itemId: c.item_id });
                if (r.ok && isObj(r.result)) {
                  l.learnWarn = r.result["other_host"] === true;
                  render();
                }
              })();
            })
          : el("span", { class: "c-chip ok", text: "Remembered", attrs: { "data-testid": "rot-learned" } }),
      ),
    );
    if (l.learnWarn === true) out.push(note(OTHER_HOST_WARNING, "att", "rot-other-host"));
  }
  return out;
}

function candidateLine(r: RotationCandidateView): string {
  return `${r.length} characters · ≈ ${Math.round(r.entropy_bits)} bits · kept as pending`;
}

function stepGenerate(v: PanelView, c: RotationCurrent, l: Local): HTMLElement[] {
  const out: HTMLElement[] = [];
  const cand = v.candidate ?? l.typedResult;
  if (c.has_candidate) {
    if (cand) {
      out.push(note(candidateLine(cand), "muted", "rot-candidate"));
      if (cand.weak) out.push(note(WEAK_TEXT, "att", "rot-weak"));
      if (cand.page_rules_ignored) out.push(note("The page's password rules couldn't be read, so they were ignored.", "muted", "rot-rules-ignored"));
      if (cand.override_status === "invalid") out.push(note("This login's saved generator settings are invalid and were ignored.", "muted"));
    } else out.push(note("A new password is kept as pending.", "muted", "rot-candidate"));
    return out;
  }
  const gen = async (req: PageRequest): Promise<void> => {
    l.generateError = null;
    const r = await act(c, "Generating and checking against breach lists…", req);
    if (!r.ok && r.error !== "reauth_required") {
      l.generateError = r.error;
      // The error text goes under the step, not twice.
      l.message = null;
    }
    render();
  };
  out.push(
    el(
      "div",
      { class: "c-hstack" },
      btn(l.generateError && !isPolicyError(l.generateError) ? "Retry" : "Generate", "rot-generate", () => void gen({ type: "rotation.generate", vaultId: c.vault_id, itemId: c.item_id }), "pri", v.onPage ? {} : { disabled: "" }),
      l.typing ? null : btn(TYPE_INSTEAD, "rot-type", () => ((l.typing = true), render()), "ghost", v.onPage ? {} : { disabled: "" }),
    ),
  );
  if (l.generateError) {
    out.push(note(rotationErrorText(l.generateError, c.host), "danger", "rot-generate-error"));
    if (isPolicyError(l.generateError)) {
      // Lead decision (b): a preset becomes the item's generator override, then generate again.
      out.push(
        el(
          "div",
          { class: "c-hstack sp-wrap", attrs: { "data-testid": "rot-presets" } },
          ...PRESETS.map((p) => btn(p.label, `rot-preset-${p.id}`, () => void gen({ type: "rotation.preset", vaultId: c.vault_id, itemId: c.item_id, preset: p.id }))),
        ),
      );
    }
  }
  if (l.typing) out.push(typedForm(c, l));
  return out;
}

/** Q8: a password typed here (masked, never in the page), breach-checked and saved as the candidate. */
function typedForm(c: RotationCurrent, l: Local): HTMLElement {
  const input = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "off", spellcheck: "false", "data-testid": "rot-typed", "aria-label": "New password", id: "rot-typed" } });
  const form = el(
    "form",
    { class: "c-stack", attrs: { "data-testid": "rot-typed-form" } },
    el("label", { class: "c-field-l", text: "New password (typed here, never in the page)", attrs: { for: "rot-typed" } }),
    input,
    el("div", { class: "c-hstack" }, el("button", { class: "c-btn sm pri", text: "Use this password", attrs: { type: "submit", "data-testid": "rot-typed-save" } }), btn("Cancel", "rot-typed-cancel", () => ((l.typing = false), render()), "quiet")),
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = input.value;
    input.value = "";
    if (!value) return;
    const bytes = secretBytes(value);
    void (async () => {
      const req: PageRequest = { type: "rotation.saveTyped", vaultId: c.vault_id, itemId: c.item_id, password: bytes };
      const sent = act(c, "Checking against breach lists and saving…", req);
      // Posted (serialised) by sendMessage synchronously; the bytes don't outlive the request here, and
      // the request is never kept for a retry (P6E-1: a D24 re-auth asks for the password again).
      wipeBytes(bytes);
      const r = await sent;
      if (r.ok && isObj(r.result)) {
        l.typing = false;
        l.typedResult = r.result as unknown as RotationCandidateView;
      }
      render();
    })();
  });
  setTimeout(() => input.focus(), 0);
  return form;
}

function stepFill(v: PanelView, c: RotationCurrent, l: Local): HTMLElement[] {
  const out: HTMLElement[] = [];
  const can = v.onPage && c.has_candidate && !c.unconfirmed && c.sub_step !== "submitted" && c.sub_step !== "verifying";
  if (c.has_candidate && !c.unconfirmed && c.sub_step !== "submitted" && c.sub_step !== "verifying") {
    out.push(note("Fills the current and the new password in this page's change form and submits it, in one step.", "muted"));
    out.push(
      el(
        "div",
        { class: "c-hstack" },
        btn("Fill and submit", "rot-fill-submit", () => void act(c, "Filling and submitting…", { type: "rotation.fillSubmit", vaultId: c.vault_id, itemId: c.item_id }), "pri", can ? {} : { disabled: "" }),
      ),
    );
  }
  if (v.submitPending) out.push(note("Recording that the form was submitted… (retrying)", "muted", "rot-submit-pending"));
  if (v.suggestion) out.push(note(suggestionText(v.suggestion), v.suggestion === "error_near_field" ? "att" : "muted", "rot-suggestion"));
  void l;
  return out;
}

function outcome(c: RotationCurrent, label: string, outcome: "rotated" | "rejected" | "abandon" | "skip" | "site_broken" | "account_closed" | "resolve", extra: { snooze?: Snooze; reason?: ClosedReason; works?: Works } = {}): void {
  void act(c, label, {
    type: "rotation.outcome",
    vaultId: c.vault_id,
    itemId: c.item_id,
    outcome,
    snooze: extra.snooze ?? null,
    reason: extra.reason ?? null,
    works: extra.works ?? null,
  }).then(() => {
    local(c).menu = null;
    upNext = null;
  });
}

function skipMenu(c: RotationCurrent, prefix: string): HTMLElement {
  const opts: Array<[Snooze, string]> = [
    ["day", "A day"],
    ["week", "A week"],
    ["month", "A month"],
    ["never", "Don't ask again"],
  ];
  return el("div", { class: "c-hstack sp-wrap", attrs: { "data-testid": `${prefix}skip-menu` } }, ...opts.map(([s, t]) => btn(t, `${prefix}skip-${s}`, () => outcome(c, "Saving…", "skip", { snooze: s }), "ghost")));
}

function closedMenu(c: RotationCurrent, prefix: string): HTMLElement {
  return el(
    "div",
    { class: "c-stack", attrs: { "data-testid": `${prefix}closed-menu` } },
    el(
      "div",
      { class: "c-hstack sp-wrap" },
      btn("I closed the account", `${prefix}closed-closed`, () => outcome(c, "Saving…", "account_closed", { reason: "closed" }), "ghost"),
      btn("I won't use it again", `${prefix}closed-abandoned`, () => outcome(c, "Saving…", "account_closed", { reason: "abandoned" }), "ghost"),
    ),
    // §3.1: before abandoning, at least change the password to a random one.
    note("Won't use it again? Better rotate it to a random password first, then abandon it.", "muted"),
  );
}

function stepConfirm(v: PanelView, c: RotationCurrent, l: Local): HTMLElement[] {
  const out: HTMLElement[] = [];
  if (!c.has_candidate && !c.unconfirmed) {
    // Nothing generated yet: only skip / closed / broken make sense.
    out.push(
      el(
        "div",
        { class: "c-hstack sp-wrap" },
        btn("Skip for now", "rot-skip", () => ((l.menu = l.menu === "skip" ? null : "skip"), render()), "ghost"),
        btn("Account closed", "rot-closed", () => ((l.menu = l.menu === "closed" ? null : "closed"), render()), "ghost"),
        btn("Site broken", "rot-broken", () => outcome(c, "Saving…", "site_broken"), "ghost"),
      ),
    );
    if (l.menu === "skip") out.push(skipMenu(c, "rot-"));
    if (l.menu === "closed") out.push(closedMenu(c, "rot-"));
    return out;
  }
  if (c.unconfirmed) {
    // §10 / rule 4: the owner says which password works; the destructive choices say the new one was
    // never submitted, and the candidate still goes to history.
    out.push(
      el(
        "div",
        { class: "c-hstack sp-wrap" },
        btn("New one works", "rot-resolve-candidate", () => outcome(c, "Saving…", "resolve", { works: "candidate" }), "pri"),
        btn("Old one still works", "rot-resolve-current", () => outcome(c, "Saving…", "resolve", { works: "current" })),
      ),
    );
    const aria = (t: string): Record<string, string> => ({ "aria-label": `${NEVER_SUBMITTED}: ${t}` });
    out.push(
      el(
        "div",
        { class: "sp-never", attrs: { "data-testid": "rot-never-submitted" } },
        el("span", { class: "c-label", text: NEVER_SUBMITTED }),
        el(
          "div",
          { class: "c-hstack sp-wrap" },
          btn("Stop this attempt", "rot-never-abandon", () => outcome(c, "Saving…", "abandon"), "ghost", aria("stop this attempt")),
          btn("Skip for now", "rot-never-skip", () => ((l.menu = l.menu === "skip" ? null : "skip"), render()), "ghost", aria("skip for now")),
          btn("Account closed", "rot-never-closed", () => ((l.menu = l.menu === "closed" ? null : "closed"), render()), "ghost", aria("account closed")),
        ),
      ),
    );
    if (l.menu === "skip") out.push(skipMenu(c, "rot-never-"));
    if (l.menu === "closed") out.push(closedMenu(c, "rot-never-"));
    out.push(note(BOTH_KEPT, "muted", "rot-both-kept"));
    return out;
  }
  const submitted = c.sub_step === "submitted" || c.sub_step === "verifying";
  if (submitted) {
    // Verify (§2.6 step 5), offered for every item.
    out.push(
      el(
        "div",
        { class: "sp-verify", attrs: { "data-testid": "rot-verify" } },
        el("span", { class: "c-hint", text: VERIFY_HINT }),
        btn(FILL_NEW, "rot-fill-new", () => void act(c, "Filling the login form…", { type: "rotation.verifyFill", vaultId: c.vault_id, itemId: c.item_id }), "ghost", v.onPage ? {} : { disabled: "" }),
      ),
    );
  }
  out.push(
    el(
      "div",
      { class: "c-hstack sp-wrap" },
      btn("Rotated", "rot-rotated", () => outcome(c, "Saving…", "rotated"), "pri", submitted ? {} : { disabled: "" }),
      btn("The site refused it", "rot-rejected", () => outcome(c, "Saving…", "rejected"), "sec", submitted ? {} : { disabled: "" }),
      btn("Site broken", "rot-broken", () => outcome(c, "Saving…", "site_broken"), "ghost"),
    ),
  );
  if (!submitted) {
    // Before the submit the candidate was never typed into the site: stopping keeps the old password
    // (the candidate goes to history as unused, §10).
    out.push(
      el(
        "div",
        { class: "c-hstack sp-wrap" },
        btn("Stop and keep the old password", "rot-abandon", () => outcome(c, "Saving…", "abandon"), "ghost"),
        btn("Skip for now", "rot-skip", () => ((l.menu = l.menu === "skip" ? null : "skip"), render()), "ghost"),
        btn("Account closed", "rot-closed", () => ((l.menu = l.menu === "closed" ? null : "closed"), render()), "ghost"),
      ),
    );
    if (l.menu === "skip") out.push(skipMenu(c, "rot-"));
    if (l.menu === "closed") out.push(closedMenu(c, "rot-"));
  }
  out.push(note(BOTH_KEPT, "muted", "rot-both-kept"));
  return out;
}

/** D24 standalone (rule 6): the item's re-auth grant, the MP typed here, then the request again. */
function reauthForm(): HTMLElement {
  const r = reauthFor!;
  const input = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", id: "rot-mp", "data-testid": "rot-mp" } });
  const msg = el("div", {});
  const form = el(
    "form",
    { class: "c-surf c-stack", attrs: { "data-testid": "rot-reauth" } },
    el("label", { class: "c-field-l", text: "This login is sensitive. Type your master password to go on.", attrs: { for: "rot-mp" } }),
    input,
    el("div", { class: "c-hstack" }, el("button", { class: "c-btn sm pri", text: "Confirm", attrs: { type: "submit", "data-testid": "rot-mp-ok" } }), btn("Cancel", "rot-mp-cancel", () => ((reauthFor = null), render()), "quiet")),
    msg,
  );
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const value = input.value;
    input.value = "";
    if (!value) return;
    const mp = secretBytes(value);
    const sent = request({ type: "vault.reauth", vaultId: r.vaultId, itemId: r.itemId, mp });
    wipeBytes(mp);
    void sent.then(async (res) => {
      if (!res.ok) {
        replace(msg, note(errorText(res.error), "danger", "rot-mp-error"));
        if (res.error === "reauth_locked") reauthFor = null;
        return;
      }
      reauthFor = null;
      const c = view?.current;
      if (c && c.vault_id === r.vaultId && c.item_id === r.itemId) {
        if (r.retry) await act(c, "Going on…", r.retry);
        else {
          // P6E-1: the typed password is asked for again, in an empty form.
          const l = local(c);
          l.typing = true;
          l.message = { text: RETYPE, tone: "att" };
          await refresh(true);
        }
      } else await refresh(true);
    });
  });
  setTimeout(() => input.focus(), 0);
  return form;
}

/** Standalone "Up next" (Q2 b): the queue's next ready entries, board 19's UP NEXT style. */
function upNextList(v: PanelView): HTMLElement {
  const box = el("section", { class: "sp-upnext", attrs: { "data-testid": "rot-upnext", "aria-label": "Up next" } }, el("span", { class: "c-label", text: "Up next" }));
  if (upNextError) box.append(note(rotationErrorText(upNextError, null), "danger"));
  else if (upNext === null) box.append(note("Loading…"));
  else if (upNext.length === 0) box.append(note("Nothing to rotate.", "muted", "rot-upnext-empty"));
  else {
    upNext.forEach((e, i) => {
      box.append(
        el(
          "div",
          { class: "c-row sm sp-upnext-row", attrs: { "data-testid": `rot-upnext-${i}` } },
          el("span", { class: "sp-pos c-mono", text: `#${i + 1}` }),
          el("div", { class: "c-row-text" }, el("span", { class: "c-row-t", text: e.title }), el("span", { class: "c-row-s", text: [e.host, e.why].filter((x) => x).join(" · ") })),
          btn("Start", `rot-upnext-start-${i}`, () => {
            void (async () => {
              const r = await request({ type: "rotation.startFromQueue", vaultId: e.vault_id, itemId: e.item_id });
              if (!r.ok) upNextError = r.error;
              upNext = null;
              await refresh(true);
            })();
          }),
        ),
      );
    });
  }
  void v;
  return box;
}

void refresh(true);
setInterval(() => void refresh(), POLL_MS);
document.addEventListener("visibilitychange", () => {
  if (!document.hidden) void refresh(true);
});
