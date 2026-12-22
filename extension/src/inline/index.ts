// Inline suggestion iframe (inline.html, web-accessible with use_dynamic_url; DC-7, TM-R25, TM-R27):
//
// - the only input from the page is the one-time token the content script posts in; the context
//   (frame host, matches, a TOTP offer) comes from the service worker over the `pvault-inline` port;
// - lists only plain matches: never siblings, copy-only or otherwise flagged matches, never sensitive
//   (D24) items; those are in the toolbar popup (url-matching §8, DC-7). Hosts are shown as the
//   browser's punycode form;
// - board 14 E-InPage: raised dark, Space Grotesk / Fira Code from the extension's own origin (inline.css),
//   the frame host in mono in the header; the one-time-code row says "Fill code · <title>", no digits;
// - renders with textContent only (Trusted Types 'none');
// - ignores clicks unless the frame has been fully visible for ≥ 500 ms (IntersectionObserver v2
//   `trackVisibility`, visibility.ts) and the click is trusted; nothing fills before such a click;
// - never asks for the master password: when locked its Unlock asks for the desktop app's prompt or the toolbar
//   popup (D115, form-fill.md §13.4);
// - Phase 6 (rotation-agent §2.6 step 8): an item whose password change is unconfirmed comes as two
//   rows, "Current" and "New (unconfirmed)"; the second asks the worker for `which: "candidate"`.

import * as platform from "../platform/index.js";
import { el, errorText, replace } from "../shared/dom.js";
import { PORTS } from "../shared/constants.js";
import { markSvg } from "../shared/mark.js";
import { type FillWhich, WHICH_LABEL, isFillWhich } from "../shared/rotation-autofill.js";
import { RING_MAX_PERIOD, ringState } from "../shared/totp-ring.js";
import { isB64Url, isInt, isObj, isStr } from "../shared/validate.js";
import type { CorrectionKind } from "../shared/messages.js";
import { OBSERVER_DELAY_MS, VisibilityGate, geometryKey } from "./visibility.js";
import { type IdentityContext, type IdentityUi, leaveIdentity, onPlan, parseIdentityContext, showIdentity } from "./identity-view.js";
import { type CardContext, type CardUi, cardShowing, leaveCard, onCardPreview, parseCardContext, showCard } from "./card-view.js";

const root = document.getElementById("root")!;
const gate = new VisibilityGate();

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
// Our size changed (the page restyled our host): the 500 ms start again (P4A-1). Moves of the frame
// close it in the content script (fill-inline.ts).
window.addEventListener("resize", () => gate.moved(Date.now()));

interface Row {
  readonly vaultId: string;
  readonly itemId: string;
  readonly title: string;
  readonly username: string;
  /** Phase 6: only on the two rows of an unconfirmed password change. */
  readonly which: FillWhich | null;
}

function rowOf(v: unknown): Row | null {
  if (!isObj(v) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isStr(v["title"], 1024)) return null;
  if (v["which"] !== undefined && !isFillWhich(v["which"])) return null;
  return {
    vaultId: v["vault_id"],
    itemId: v["item_id"],
    title: v["title"],
    username: isStr(v["username"], 1024) ? v["username"] : "",
    which: isFillWhich(v["which"]) ? v["which"] : null,
  };
}

let port: platform.Port | null = null;
let busy = false;
const note = el("p", { class: "c-cap c-muted inl-note inline-note", attrs: { role: "status" } });

function onPick(type: "inline.fill" | "inline.fillOtp", r: Row): (e: Event) => void {
  return (e) => {
    if (!e.isTrusted || busy || !port) return;
    if (!gate.interactive(Date.now())) {
      note.textContent = "Not ready. Try again in a moment.";
      return;
    }
    busy = true;
    note.textContent = "Filling…";
    port.post(type === "inline.fill" && r.which === "candidate" ? { type, vaultId: r.vaultId, itemId: r.itemId, which: "candidate" } : { type, vaultId: r.vaultId, itemId: r.itemId });
  };
}

/** Board 14 E-InPage: every surface names its host, in mono. */
function header(host: string): HTMLElement {
  return el(
    "div",
    { class: "inl-head" },
    el("span", { class: "inl-brand", attrs: { "aria-label": "Password Vault" } }, markSvg({ size: 16 })),
    el("span", { class: "c-mono inl-host", text: host, attrs: { "data-testid": "inline-host" } }),
  );
}

/** The avatar tile: the title's first letter, a hue picked from the title (C v2 id_1 … id_6). */
function avatar(title: string): HTMLElement {
  const letter = Array.from(title.trim())[0]?.toUpperCase() ?? "?";
  let h = 0;
  for (const ch of title) h = (h * 31 + (ch.codePointAt(0) ?? 0)) >>> 0;
  return el("span", { class: `c-av sm id${(h % 6) + 1}`, text: letter, attrs: { "aria-hidden": "true" } });
}

function message(host: string, text: string, testid: string): void {
  replace(root, header(host), el("p", { class: "inl-msg c-muted", text, attrs: { "data-testid": testid } }));
}

/** D115 (form-fill.md §13.4): locked, with an Unlock that opens the prompt elsewhere, never a field here. */
function lockedView(host: string): void {
  const text = el("p", { class: "inl-msg c-muted", text: "Locked.", attrs: { role: "status", "data-testid": "inline-locked" } });
  const b = el("button", { class: "c-btn sm pri inl-unlock", text: "Unlock", attrs: { type: "button", "data-testid": "inline-unlock" } });
  b.addEventListener("click", (e) => {
    if (!e.isTrusted || !port || b.disabled) return;
    if (!gate.interactive(Date.now())) {
      text.textContent = "Not ready. Try again in a moment.";
      return;
    }
    b.disabled = true;
    port.post({ type: "inline.unlock" });
  });
  unlockNote = (where) => {
    b.disabled = false;
    text.textContent = where === "desktop" ? "Unlock in the desktop app's prompt." : where === "popup" ? "Unlock in the toolbar popup." : "Unlock from the toolbar button.";
    if (where === "none") b.remove();
  };
  replace(root, header(host), text, el("div", { class: "inl-actions" }, b));
}

/** Set while the locked view shows: what the worker's answer to its Unlock says. */
let unlockNote: ((where: string) => void) | null = null;

const SVG = "http://www.w3.org/2000/svg";
const RING_R = 8;
const RING_C = 2 * Math.PI * RING_R;
let ringTimer: ReturnType<typeof setInterval> | null = null;

/**
 * The one-time-code row's countdown ring (lead-approved addition): drawn from `period` / `remaining_s`
 * (numbers only; the code itself never comes here), counted down and wrapped locally once a second
 * (periods are epoch-aligned, shared/totp-ring.ts), so it needs no further request. No digits, no text.
 */
function ring(period: number, remaining: number): SVGSVGElement | null {
  if (ringState(period, remaining, 0) === null) return null;
  const svg = document.createElementNS(SVG, "svg");
  svg.setAttribute("class", "inl-ring");
  svg.setAttribute("width", "20");
  svg.setAttribute("height", "20");
  svg.setAttribute("viewBox", "0 0 20 20");
  svg.setAttribute("aria-hidden", "true");
  svg.setAttribute("data-testid", "inline-otp-ring");
  const track = document.createElementNS(SVG, "circle");
  const arc = document.createElementNS(SVG, "circle");
  for (const c of [track, arc]) {
    c.setAttribute("cx", "10");
    c.setAttribute("cy", "10");
    c.setAttribute("r", String(RING_R));
    c.setAttribute("fill", "none");
    c.setAttribute("stroke-width", "2");
  }
  track.setAttribute("class", "inl-ring-track");
  arc.setAttribute("class", "inl-ring-arc");
  arc.setAttribute("stroke-dasharray", RING_C.toFixed(3));
  arc.setAttribute("transform", "rotate(-90 10 10)");
  svg.append(track, arc);
  const from = Date.now();
  const draw = (): void => {
    const st = ringState(period, remaining, Date.now() - from);
    if (!st) return;
    arc.setAttribute("stroke-dashoffset", (RING_C * (1 - st.fraction)).toFixed(3));
  };
  draw();
  ringTimer = setInterval(draw, 1_000);
  return svg;
}

function ringOf(o: unknown): SVGSVGElement | null {
  if (!isObj(o) || !isInt(o["period"], 1, RING_MAX_PERIOD) || !isInt(o["remaining_s"], 1, RING_MAX_PERIOD)) return null;
  return ring(o["period"], o["remaining_s"]);
}

// ---------------------------------------------------------------------------------------------------
// F2 "teach this field" (form-fill.md §10.5): what the field the iframe is open for really is, for one
// of the logins it offers (or, from the popup's pick mode, the login chosen there).

/** The kinds, in the order shown. */
export const TEACH_KINDS: ReadonlyArray<readonly [CorrectionKind, string]> = [
  ["username", "Username"],
  ["current_password", "Password"],
  ["new_password", "New password"],
  ["otp", "One-time code"],
  ["ignore", "Don't fill here"],
];

interface TeachItem {
  readonly vaultId: string;
  readonly itemId: string;
  /** Null for a sensitive (D24) item from pick mode: its title isn't shown in the page (DC-7). */
  readonly title: string | null;
}

function teachView(host: string, items: readonly TeachItem[]): void {
  if (ringTimer !== null) clearInterval(ringTimer);
  ringTimer = null;
  let chosen = items[0]!;
  const pick =
    items.length > 1
      ? el(
          "select",
          { class: "c-input inl-teach-item", attrs: { "aria-label": "Login", "data-testid": "inline-teach-item" }, on: { change: (e: Event) => (chosen = items[(e.target as HTMLSelectElement).selectedIndex] ?? chosen) } },
          ...items.map((i) => el("option", { text: i.title ?? "The login you chose" })),
        )
      : null;
  const kinds = TEACH_KINDS.map(([kind, label]) =>
    el("button", {
      class: "inl-kind",
      text: label,
      attrs: { type: "button", "data-testid": `inline-teach-${kind}` },
      on: {
        click: (e: Event) => {
          if (!e.isTrusted || busy || !port) return;
          if (!gate.interactive(Date.now())) {
            note.textContent = "Not ready. Try again in a moment.";
            return;
          }
          busy = true;
          note.textContent = "Saving…";
          port.post({ type: "inline.teach", vaultId: chosen.vaultId, itemId: chosen.itemId, kind });
        },
      },
    }),
  );
  const who = items.length === 1 ? (items[0]!.title === null ? "the login you chose" : items[0]!.title) : null;
  replace(
    root,
    header(host),
    el("p", { class: "inl-teach-q", text: who ? `This field is, for ${who}:` : "This field is:", attrs: { "data-testid": "inline-teach" } }),
    pick,
    el("div", { class: "inl-kinds" }, ...kinds),
    note,
  );
}

/** F3: the identity UI's hooks (identity-view.ts). */
function identityUi(host: string, back: (() => void) | null): IdentityUi {
  return {
    root,
    header: () => header(host),
    note,
    back,
    send: (e, m, busyText) => {
      // The automatic preview request isn't a click; Fill and the ID-number rows are.
      const click = m["type"] !== "inline.identityPlan";
      if (!port || (click && (!e.isTrusted || busy))) return false;
      if (click && !gate.interactive(Date.now())) {
        note.textContent = "Not ready. Try again in a moment.";
        return false;
      }
      if (click) busy = true;
      if (busyText) note.textContent = busyText;
      port.post(m);
      return true;
    },
  };
}

/** F4: the card UI's hooks (card-view.ts). */
function cardUi(host: string, back: (() => void) | null): CardUi {
  return {
    root,
    header: () => header(host),
    note,
    back,
    send: (e, m, busyText) => {
      // The automatic preview request isn't a click; Fill is.
      const click = m["type"] !== "inline.cardPreview";
      if (!port || (click && (!e.isTrusted || busy))) return false;
      if (click && !gate.interactive(Date.now())) {
        note.textContent = "Not ready. Try again in a moment.";
        return false;
      }
      if (click) busy = true;
      if (busyText) note.textContent = busyText;
      port.post(m);
      return true;
    },
  };
}

function render(msg: unknown): void {
  if (!isObj(msg)) return;
  if (msg["type"] === "inline.cardPreview") {
    onCardPreview(msg, (c) => errorText(c));
    return;
  }
  if (msg["type"] === "inline.identityPlan") {
    onPlan(msg, (c) => errorText(c));
    return;
  }
  if (msg["type"] === "inline.taught") {
    busy = false;
    if (msg["ok"] === true) {
      note.textContent = "Saved.";
      setTimeout(() => port?.post({ type: "inline.close" }), 900);
    } else {
      note.textContent = errorText(isStr(msg["error"], 64) ? msg["error"] : "unavailable");
    }
    return;
  }
  if (msg["type"] === "inline.unlock") {
    unlockNote?.(isStr(msg["where"], 16) ? msg["where"] : "none");
    return;
  }
  if (msg["type"] === "inline.context" || msg["type"] === "inline.error") {
    unlockNote = null;
    if (ringTimer !== null) clearInterval(ringTimer);
    ringTimer = null;
  }
  if (msg["type"] === "inline.result") {
    busy = false;
    const err = isStr(msg["error"], 64) ? msg["error"] : "fill_failed";
    const skipped = isInt(msg["skipped"], 1, 200) ? msg["skipped"] : 0;
    note.textContent =
      msg["ok"] === true
        ? skipped > 0
          ? `Filled. ${skipped} field${skipped === 1 ? "" : "s"} changed on the page and ${skipped === 1 ? "was" : "were"} skipped.`
          : "Filled."
        : err === "reauth_in_popup"
          ? "Confirm with your master password in the toolbar button."
          : cardShowing() && err === "reauth_required"
            ? "The PIN or master password was not confirmed. Nothing was filled."
          : cardShowing() && err === "unsupported"
            ? "The computer's app needs an update to fill cards."
          : err === "page_changed"
            ? "The page changed. Nothing was filled; open the preview again."
            : errorText(err);
    return;
  }
  if (msg["type"] === "inline.error") {
    replace(root, el("p", { class: "inl-msg c-muted", text: errorText(isStr(msg["error"], 64) ? msg["error"] : "unavailable") }));
    return;
  }
  if (msg["type"] !== "inline.context") return;
  leaveIdentity();
  leaveCard();
  const host = isStr(msg["host"], 512) ? msg["host"] : "";
  const idc: IdentityContext | null = msg["identity"] === undefined ? null : parseIdentityContext(msg["identity"]);
  const cc: CardContext | null = msg["card"] === undefined ? null : parseCardContext(msg["card"]);
  if (msg["state"] !== "unlocked") {
    // DC-7: no master-password field in page-embedded UI.
    lockedView(host);
    return;
  }
  // F2 pick mode: straight to the teach view for the popup's login.
  const t = msg["teach"];
  if (isObj(t) && isB64Url(t["vault_id"], 64) && isB64Url(t["item_id"], 64)) {
    teachView(host, [{ vaultId: t["vault_id"], itemId: t["item_id"], title: isStr(t["title"], 1024) ? t["title"] : null }]);
    return;
  }
  const rows: HTMLElement[] = [];
  const otp = rowOf(msg["otp"]);
  if (otp) {
    // Decision 12: "Fill code · <title>", never the digits (they go straight into the field on a click).
    rows.push(
      el(
        "button",
        { class: "c-row inl-row", attrs: { type: "button", "data-testid": "inline-otp" }, on: { click: onPick("inline.fillOtp", otp) } },
        el("span", { class: "inl-otp-mark", attrs: { "aria-hidden": "true" } }, markSvg({ size: 16 })),
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: `Fill code · ${otp.title}` })),
        ringOf(msg["otp"]),
      ),
    );
  }
  const matches = Array.isArray(msg["matches"]) ? msg["matches"] : [];
  // F3: an identity field with no login to offer (or an ID-number field): the identity view at once.
  if (idc && (idc.idNumber || (rows.length === 0 && matches.length === 0))) {
    showIdentity(identityUi(host, null), idc);
    return;
  }
  // F4: a card field with no login to offer: the card view at once.
  if (cc && rows.length === 0 && matches.length === 0) {
    showCard(cardUi(host, null), cc);
    return;
  }
  for (const m of matches) {
    const r = rowOf(m);
    if (!r) continue;
    rows.push(
      el(
        "button",
        { class: "c-row inl-row", attrs: { type: "button", "data-testid": "inline-match", ...(r.which ? { "data-which": r.which } : {}) }, on: { click: onPick("inline.fill", r) } },
        avatar(r.title),
        el(
          "span",
          { class: "c-row-text" },
          el("span", { class: "c-row-t title", text: r.title }),
          el("span", { class: "c-row-s", text: r.which ? `${r.username} · ${WHICH_LABEL[r.which]}` : r.username }),
        ),
      ),
    );
  }
  if (idc) {
    // F3: a sign-up / login field that is also an identity field keeps one icon; its menu adds this row.
    const again = (): void => render(msg);
    rows.push(
      el(
        "button",
        { class: "c-row inl-row", attrs: { type: "button", "data-testid": "inline-identity-open" }, on: { click: (e: Event) => e.isTrusted && !busy && showIdentity(identityUi(host, again), idc) } },
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: "Fill identity…" })),
      ),
    );
  }
  if (cc) {
    // F4: a field that is also a login field keeps one icon; its menu adds this row.
    const again = (): void => render(msg);
    rows.push(
      el(
        "button",
        { class: "c-row inl-row", attrs: { type: "button", "data-testid": "inline-card-open" }, on: { click: (e: Event) => e.isTrusted && !busy && showCard(cardUi(host, again), cc) } },
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: "Fill card…" })),
      ),
    );
  }
  if (rows.length === 0) {
    message(host, "No logins to fill here. The toolbar button lists more.", "inline-empty");
    return;
  }
  // F2: "Fix this field" teaches the field this iframe is open for, for one of the logins listed.
  const teachable: TeachItem[] = [];
  for (const m of matches) {
    const r = rowOf(m);
    if (r && !teachable.some((x) => x.itemId === r.itemId && x.vaultId === r.vaultId)) teachable.push({ vaultId: r.vaultId, itemId: r.itemId, title: r.title });
  }
  const fix =
    teachable.length > 0
      ? el("button", {
          class: "inl-fix",
          text: "Fix this field",
          attrs: { type: "button", "data-testid": "inline-fix" },
          on: { click: (e: Event) => e.isTrusted && !busy && teachView(host, teachable) },
        })
      : null;
  replace(root, header(host), el("div", { class: "c-rows inl-list" }, ...rows), fix, note);
}

let started = false;
window.addEventListener("message", (e) => {
  // P4A-9: only our embedder (the content script in the parent frame) can hand us the token, and only
  // the first one counts. The worker checks that `e.origin` is the origin of the frame it issued the
  // token to.
  if (e.source !== window.parent || started) return;
  if (!isObj(e.data) || e.data["type"] !== "pvault-inline-token" || !isStr(e.data["token"], 64, 32)) return;
  started = true;
  const p = platform.connect(PORTS.inline);
  port = p;
  p.onMessage(render);
  p.onDisconnect(() => {
    port = null;
    if (ringTimer !== null) clearInterval(ringTimer);
    ringTimer = null;
    replace(root, el("p", { class: "inl-msg c-muted", text: "Closed." }));
  });
  p.post({ type: "inline.hello", token: e.data["token"], origin: e.origin });
});

document.addEventListener("keydown", (e) => {
  if (e.key === "Escape") port?.post({ type: "inline.close" });
});
