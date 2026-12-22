// The save/update bar (notify.html, web-accessible with use_dynamic_url; DC-7). Same rules as the
// inline suggestion iframe:
//
// - the only input from the page is the one-time token the content script posts in; what to show
//   (host, username, new/update/locked) comes from the service worker over the `pvault-notify` port;
// - rendered with textContent only (Trusted Types 'none');
// - a click counts only once the frame has been fully visible, in the same place and size, for ≥ 500 ms
//   (IntersectionObserver v2 `trackVisibility`, inline/visibility.ts; the content script reports moves
//   of our host, P4A-1), so an overlay, an opacity trick or a last-moment move can't make the owner
//   click "Save" blind;
// - the master password is never asked here; an update of a sensitive (D24) item has no button here:
//   the bar points to the toolbar popup, which asks for the MP (P4A-2);
// - board 14 E-InPage: a raised bubble at the top right, "Save login?" (Save / Not now) or "Update
//   password?" (Update / Not now), host and username in mono. D115 (form-fill.md §13.2, §13.3) replaced
//   lead decisions 8 and 9: "Never here" on a new login, "Save as new" on an update.

import * as platform from "../platform/index.js";
import { el, errorText, replace } from "../shared/dom.js";
import { markSvg } from "../shared/mark.js";
import { isObj, isStr } from "../shared/validate.js";
import { OBSERVER_DELAY_MS, VisibilityGate, geometryKey } from "../inline/visibility.js";
import { NOTIFY_MOVED_MESSAGE, NOTIFY_PORT, NOTIFY_TOKEN_MESSAGE, type NotifyMessage, parsePendingSave } from "./protocol.js";
import { CHANGE_LABEL, COUNTRY_CHOICES } from "../shared/identity.js";
import { CARD_CHANGE_LABEL, type CardPendingView, parseCardPendingView } from "../shared/card.js";

const root = document.getElementById("root")!;
const gate = new VisibilityGate();

function interactive(): boolean {
  return gate.interactive(Date.now());
}

if ("IntersectionObserver" in window) {
  const io = new IntersectionObserver(
    (entries) => {
      for (const e of entries) {
        gate.update((e as IntersectionObserverEntry & { isVisible?: boolean }).isVisible, e.intersectionRatio, Date.now(), geometryKey(e));
      }
    },
    { threshold: [0, 0.5, 0.99, 1], trackVisibility: true, delay: OBSERVER_DELAY_MS } as IntersectionObserverInit,
  );
  io.observe(document.documentElement);
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) gate.reset();
});
window.addEventListener("resize", () => gate.moved(Date.now()));

let port: platform.Port | null = null;

function post(m: NotifyMessage): void {
  port?.post(m);
}

function button(text: string, testid: string, kind: "pri" | "sec" | "quiet", msg: NotifyMessage): HTMLButtonElement {
  const b = el("button", { class: `c-btn sm ${kind === "sec" ? "" : kind}`.trim(), text, attrs: { type: "button", "data-testid": testid } });
  b.addEventListener("click", () => {
    if (!interactive()) return;
    for (const x of Array.from(root.querySelectorAll("button"))) x.disabled = true;
    post(msg);
  });
  return b;
}

/** Board 14 E-InPage: the mark and the question as the bubble's title line. */
function titleLine(text: string, attrs: Record<string, string> = {}): HTMLElement {
  return el("p", { class: "nb-title", attrs }, markSvg({ size: 16 }), el("span", { text }));
}

function bubble(...children: Array<Node | null>): HTMLElement {
  return el("div", { class: "nb", attrs: { "data-testid": "notify" } }, ...children);
}

function plain(text: string, cls = "c-muted"): HTMLElement {
  return bubble(titleLine("Password Vault"), el("p", { class: `nb-text ${cls}`, text }));
}

function mono(text: string, testid: string): HTMLElement {
  return el("span", { class: "c-mono", text, attrs: { "data-testid": testid } });
}

// ---------------------------------------------------------------------------------------------------
// F3 identity offer (form-fill.md §11.7, D70: never silent): "Save address?" or "Update <identity>?",
// the changes each with a tick box, "Save as new", "Not now". A sensitive (D24) identity is updated only
// from the popup with the MP (standalone; P4A-2); "Save as new" stays here.

interface IdView {
  readonly kind: "new" | "update";
  readonly needs_country: boolean;
  readonly summary: { readonly name: string; readonly address: string };
  readonly update: { readonly title: string; readonly sensitive: boolean; readonly changes: ReadonlyArray<{ key: string; mode: string; old: string | null; new: string }> } | null;
}

function idView(v: unknown): IdView | null {
  if (!isObj(v) || (v["kind"] !== "new" && v["kind"] !== "update") || typeof v["needs_country"] !== "boolean" || !isObj(v["summary"])) return null;
  const s = v["summary"];
  const u = v["update"];
  let update: IdView["update"] = null;
  if (isObj(u) && isStr(u["title"], 1024) && typeof u["sensitive"] === "boolean" && Array.isArray(u["changes"])) {
    const changes = (u["changes"] as unknown[]).filter((c): c is { key: string; mode: string; old: string | null; new: string } => isObj(c) && isStr(c["key"], 32) && isStr(c["mode"], 16) && isStr(c["new"], 2048) && (c["old"] === null || isStr(c["old"], 2048)));
    update = { title: u["title"], sensitive: u["sensitive"], changes };
  }
  if (v["kind"] === "update" && !update) return null;
  return { kind: v["kind"], needs_country: v["needs_country"], summary: { name: isStr(s["name"], 2048) ? s["name"] : "", address: isStr(s["address"], 4096) ? s["address"] : "" }, update };
}

function renderIdentity(v: IdView): void {
  const body = el("div", { class: "nb-id-body" });
  if (v.summary.name) body.append(el("p", { class: "nb-id-line", text: v.summary.name, attrs: { "data-testid": "id-name" } }));
  if (v.summary.address) body.append(el("p", { class: "nb-id-line", text: v.summary.address, attrs: { "data-testid": "id-address" } }));
  const ticks: Array<[string, HTMLInputElement]> = [];
  if (v.kind === "update" && v.update) {
    for (const c of v.update.changes) {
      const box = el("input", { attrs: { type: "checkbox", "data-testid": `id-change-${c.key}` } });
      box.checked = true;
      ticks.push([c.key, box]);
      const what = c.mode === "add" ? `+ ${c.new}` : c.old !== null ? `${c.old} → ${c.new}` : c.new;
      body.append(el("label", { class: "nb-id-change" }, box, el("span", { text: `${CHANGE_LABEL[c.key] ?? c.key}: ${what}` })));
    }
  }
  let country: HTMLSelectElement | null = null;
  if (v.needs_country) {
    country = el("select", { class: "c-input nb-id-country", attrs: { "aria-label": "Country", "data-testid": "id-country" } }, el("option", { text: "Country…", attrs: { value: "" } }), ...COUNTRY_CHOICES.map(([code, name]) => el("option", { text: name, attrs: { value: code } })));
    body.append(country);
  }
  const countryOf = (): string | null | undefined => {
    if (!country) return null;
    return country.value === "" ? undefined : country.value;
  };
  const act = (text: string, testid: string, kind: "pri" | "sec", type: "notify.idSave" | "notify.idUpdate"): HTMLButtonElement => {
    const b = el("button", { class: `c-btn sm ${kind === "pri" ? "pri" : ""}`.trim(), text, attrs: { type: "button", "data-testid": testid } });
    b.addEventListener("click", () => {
      if (!interactive()) return;
      const c = countryOf();
      if (c === undefined) {
        country?.focus();
        return;
      }
      const accepted = type === "notify.idUpdate" ? ticks.filter(([, x]) => x.checked).map(([k]) => k) : [];
      if (type === "notify.idUpdate" && accepted.length === 0) return;
      for (const x of Array.from(root.querySelectorAll("button"))) x.disabled = true;
      post({ type, accepted, country: c });
    });
    return b;
  };
  const notNow = button("Not now", "not-now", "sec", { type: "notify.dismiss" });
  if (v.kind === "new") {
    replace(root, el("div", { class: "nb nb-id", attrs: { "data-testid": "notify" } }, titleLine("Save address?", { "data-testid": "message", "data-action": "id-new" }), body, el("div", { class: "nb-actions" }, act("Save address", "id-save", "pri", "notify.idSave"), notNow)));
    return;
  }
  const u = v.update!;
  const actions = u.sensitive
    ? [act("Save as new", "id-save-new", "sec", "notify.idSave"), notNow]
    : [act("Update", "id-update", "pri", "notify.idUpdate"), act("Save as new", "id-save-new", "sec", "notify.idSave"), notNow];
  if (u.sensitive) body.append(el("p", { class: "nb-id-line", text: "This identity is marked sensitive. Update it from the toolbar button." }));
  replace(root, el("div", { class: "nb nb-id", attrs: { "data-testid": "notify" } }, titleLine(`Update ${u.title}?`, { "data-testid": "message", "data-action": u.sensitive ? "id-update-sensitive" : "id-update" }), body, el("div", { class: "nb-actions" }, ...actions)));
}

// ---------------------------------------------------------------------------------------------------
// F4 card offer (form-fill.md §12.7, D70: never silent): "Save card?" or "Update <card>?", the changes
// each with a tick box, "Also save the security code" unticked by default, "Not now". A sensitive (D24)
// card is updated only from the popup with the MP (standalone; P4A-2). Never the number or the CVC.

function renderCard(v: CardPendingView): void {
  const body = el("div", { class: "nb-id-body" });
  body.append(el("p", { class: "nb-id-line", text: [v.summary.card, v.summary.expiry].filter((x) => x).join(" · "), attrs: { "data-testid": "card-summary" } }));
  if (v.summary.holder) body.append(el("p", { class: "nb-id-line", text: v.summary.holder }));
  const ticks: Array<[string, HTMLInputElement]> = [];
  if (v.kind === "update" && v.update) {
    for (const c of v.update.changes) {
      const box = el("input", { attrs: { type: "checkbox", "data-testid": `card-change-${c.key}` } });
      box.checked = c.ticked;
      ticks.push([c.key, box]);
      const what = c.key === "cvv" ? "save the typed code" : c.old !== null ? `${c.old} → ${c.new}` : c.new;
      body.append(el("label", { class: "nb-id-change" }, box, el("span", { text: `${CARD_CHANGE_LABEL[c.key] ?? c.key}: ${what}` })));
    }
  }
  let cvv: HTMLInputElement | null = null;
  if (v.kind === "new" && v.has_cvv) {
    cvv = el("input", { attrs: { type: "checkbox", "data-testid": "card-save-cvv" } });
    cvv.checked = false;
    body.append(el("label", { class: "nb-id-change" }, cvv, el("span", { text: "Also save the security code" })));
  }
  const act = (text: string, testid: string, kind: "pri" | "sec", type: "notify.cardSave" | "notify.cardUpdate"): HTMLButtonElement => {
    const b = el("button", { class: `c-btn sm ${kind === "pri" ? "pri" : ""}`.trim(), text, attrs: { type: "button", "data-testid": testid } });
    b.addEventListener("click", () => {
      if (!interactive()) return;
      const accepted = type === "notify.cardUpdate" ? ticks.filter(([, x]) => x.checked).map(([k]) => k) : [];
      if (type === "notify.cardUpdate" && accepted.length === 0) return;
      for (const x of Array.from(root.querySelectorAll("button"))) x.disabled = true;
      post({ type, accepted, saveCvv: cvv?.checked === true });
    });
    return b;
  };
  const notNow = button("Not now", "not-now", "sec", { type: "notify.dismiss" });
  if (v.kind === "new") {
    replace(root, el("div", { class: "nb nb-id", attrs: { "data-testid": "notify" } }, titleLine("Save card?", { "data-testid": "message", "data-action": "card-new" }), body, el("div", { class: "nb-actions" }, act("Save card", "card-save", "pri", "notify.cardSave"), notNow)));
    return;
  }
  const u = v.update!;
  if (u.sensitive) body.append(el("p", { class: "nb-id-line", text: "This card is marked sensitive. Update it from the toolbar button." }));
  const actions = u.sensitive ? [notNow] : [act("Update", "card-update", "pri", "notify.cardUpdate"), notNow];
  replace(root, el("div", { class: "nb nb-id", attrs: { "data-testid": "notify" } }, titleLine(`Update ${u.title}?`, { "data-testid": "message", "data-action": u.sensitive ? "card-update-sensitive" : "card-update" }), body, el("div", { class: "nb-actions" }, ...actions)));
}

function render(msg: unknown): void {
  if (!isObj(msg) || !isStr(msg["type"], 32)) return;
  if (msg["type"] === "notify.error") {
    const text = errorText(isStr(msg["error"], 64) ? msg["error"] : "internal");
    replace(root, bubble(titleLine("Password Vault"), el("p", { class: "nb-text c-hint dng", text, attrs: { role: "alert" } }), el("div", { class: "nb-actions" }, button("Close", "not-now", "sec", { type: "notify.dismiss" }))));
    return;
  }
  if (msg["type"] === "notify.result") {
    const done = msg["done"];
    replace(root, plain(done === "saved" ? "Saved." : done === "updated" ? "Updated." : done === "never" ? "Logins aren't offered for saving here any more. Undo it from the toolbar button." : ""));
    return;
  }
  if (msg["type"] !== "notify.context") return;
  const p = parsePendingSave(msg["pending"]);
  const idp = p ? null : idView(msg["identity"]);
  if (idp) {
    renderIdentity(idp);
    return;
  }
  const cdp = p ? null : parseCardPendingView(msg["card"]);
  if (cdp) {
    renderCard(cdp);
    return;
  }
  if (!p) {
    replace(root, plain("Nothing to save."));
    return;
  }
  const user = mono(p.username || "(no username)", "username");
  const host = mono(p.host, "host");
  const notNow = button("Not now", "not-now", "sec", { type: "notify.dismiss" });
  // D115: a second login; it changes nothing of the saved one, so a sensitive one asks for no MP.
  const saveNew = button("Save as new", "save-new", "sec", { type: "notify.saveNew" });
  if (p.sensitive) {
    // D24: a sensitive item is updated only from the popup, with the MP (P4A-2).
    replace(
      root,
      bubble(
        titleLine("Update password?", { "data-testid": "message", "data-action": "update-sensitive" }),
        el("p", { class: "nb-text c-muted" }, user, " · ", host),
        el("p", { class: "nb-text c-muted", text: "This login is marked sensitive. Update it from the toolbar button." }),
        el("div", { class: "nb-actions" }, saveNew, notNow),
      ),
    );
    return;
  }
  if (p.action === "new") {
    replace(
      root,
      bubble(
        titleLine("Save login?", { "data-testid": "message", "data-action": "new" }),
        el(
          "dl",
          { class: "nb-grid" },
          el("dt", { text: "Site" }),
          el("dd", {}, host),
          el("dt", { text: "User" }),
          el("dd", {}, user),
          el("dt", { text: "Password" }),
          // A fixed mask: the bar never gets the password, nor its length.
          el("dd", {}, el("span", { class: "c-mono nb-mask", text: "••••••••", attrs: { "aria-label": "hidden" } }), p.generated ? el("span", { class: "c-muted", text: " generated" }) : null),
        ),
        el("div", { class: "nb-actions" }, button("Save", "save", "pri", { type: "notify.save" }), notNow, p.generated ? null : button("Never here", "never-here", "quiet", { type: "notify.never" })),
      ),
    );
    return;
  }
  // The old password stays in the item's history (vault-format §5).
  replace(
    root,
    bubble(
      titleLine("Update password?", { "data-testid": "message", "data-action": "update" }),
      el("p", { class: "nb-text c-muted" }, user, " · ", host, " · the old one stays in history"),
      el("div", { class: "nb-actions" }, button("Update", "update", "pri", { type: "notify.update" }), saveNew, notNow),
    ),
  );
}

let started = false;
window.addEventListener("message", (e) => {
  // P4A-9: only our embedder (the content script in the parent frame) talks to us.
  if (e.source !== window.parent || !isObj(e.data)) return;
  if (e.data["type"] === NOTIFY_MOVED_MESSAGE) {
    gate.moved(Date.now());
    return;
  }
  // Only the first token counts; the worker checks `e.origin` against the frame it issued it to.
  if (started || e.data["type"] !== NOTIFY_TOKEN_MESSAGE || !isStr(e.data["token"], 64, 32)) return;
  started = true;
  const p = platform.connect(NOTIFY_PORT);
  port = p;
  p.onMessage(render);
  p.onDisconnect(() => {
    port = null;
    replace(root, plain("Closed."));
  });
  p.post({ type: "notify.hello", token: e.data["token"], origin: e.origin });
});
