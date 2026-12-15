// F4 card views of the inline iframe (docs/spec/form-fill.md §12.3–12.5; D69, D70): the card picker
// (title, brand •••• last4, expiry), the preview (field label → masked value; skipped rows with the
// reason; the CVC row with a tick box), "Fills into <origin>" for a cross-origin frame, the line about
// card fields in other frames (each needs its own start), and Fill, which asks for the PIN / MP every
// time. Nothing secret is ever shown here: the preview comes from the card's overview only.

import { el, replace } from "../shared/dom.js";
import { CARD_SKIP_TEXT, CC_LABEL, CVC_TICKED_DEFAULT, type CardRow, type PreviewRow, cardExpired, expiryText, fillFields, isCcType, maskedCard, parseCardPreview, parseCardRows } from "../shared/card.js";
import { isInt, isObj, isStr } from "../shared/validate.js";

export interface CardContext {
  readonly fieldCc: string;
  readonly frameOrigin: string | null;
  readonly https: boolean;
  readonly cards: readonly CardRow[];
  readonly default: number;
  /** Card fields other frames of the tab report: their origins and types. */
  readonly elsewhere: ReadonlyArray<{ readonly origin: string; readonly cc: readonly string[] }>;
}

export function parseCardContext(v: unknown): CardContext | null {
  if (!isObj(v) || !isCcType(v["field_cc"])) return null;
  const rows = parseCardRows(v["cards"] ?? []);
  if (!rows) return null;
  const def = isInt(v["default"], 0, Math.max(0, rows.length - 1)) ? v["default"] : 0;
  const elsewhere: Array<{ origin: string; cc: string[] }> = [];
  if (Array.isArray(v["elsewhere"])) {
    for (const e of (v["elsewhere"] as unknown[]).slice(0, 8)) {
      if (isObj(e) && isStr(e["origin"], 2048, 1) && Array.isArray(e["cc"])) elsewhere.push({ origin: e["origin"], cc: (e["cc"] as unknown[]).filter(isCcType).slice(0, 8) });
    }
  }
  return { fieldCc: v["field_cc"], frameOrigin: isStr(v["frame_origin"], 2048, 1) ? v["frame_origin"] : null, https: v["https"] !== false, cards: rows, default: def, elsewhere };
}

export interface CardUi {
  readonly root: HTMLElement;
  readonly header: () => HTMLElement;
  readonly note: HTMLElement;
  /** Posts to the worker if the click may count (trusted, visible ≥ 500 ms, not busy); false otherwise. */
  readonly send: (e: Event, m: Record<string, unknown>, busyText: string) => boolean;
  readonly back: (() => void) | null;
}

interface State {
  index: number;
  rows: PreviewRow[] | null;
  expired: boolean;
  fillable: boolean;
  cvcTicked: boolean;
}

let current: { ui: CardUi; ctx: CardContext; st: State } | null = null;

function message(ui: CardUi, text: string, testid: string): void {
  replace(ui.root, ui.header(), el("p", { class: "inl-msg c-muted", text, attrs: { "data-testid": testid } }), ui.back ? backButton(ui) : null);
}

function backButton(ui: CardUi): HTMLElement {
  return el("button", { class: "inl-fix", text: "Back", attrs: { type: "button", "data-testid": "inline-card-back" }, on: { click: (e: Event) => e.isTrusted && ui.back?.() } });
}

/** The card view for a field. */
export function showCard(ui: CardUi, ctx: CardContext): void {
  if (!ctx.https) return message(ui, "Cards fill only on https pages.", "inline-card-http");
  if (ctx.cards.length === 0) return message(ui, "No cards saved. Add one in the desktop app.", "inline-card-empty");
  current = { ui, ctx, st: { index: ctx.default, rows: null, expired: false, fillable: false, cvcTicked: CVC_TICKED_DEFAULT } };
  draw();
  ask();
}

function ask(): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  const r = ctx.cards[st.index];
  if (!r) return;
  st.rows = null;
  draw();
  ui.send(new Event("x"), { type: "inline.cardPreview", vaultId: r.vaultId, itemId: r.itemId }, "");
}

function pickLabel(r: CardRow): string {
  const exp = expiryText(r.expMonth, r.expYear);
  return [r.title, maskedCard(r.brand, r.last4), exp].filter((x) => x).join(" · ");
}

function elsewhereLine(ctx: CardContext): HTMLElement | null {
  if (ctx.elsewhere.length === 0) return null;
  const kinds = [...new Set(ctx.elsewhere.flatMap((e) => e.cc.map((c) => (isCcType(c) ? CC_LABEL[c] : c))))];
  const origins = [...new Set(ctx.elsewhere.map((e) => e.origin))];
  return el("p", {
    class: "inl-id-where",
    text: `${kinds.join(", ")} ${kinds.length === 1 ? "is" : "are"} in other fields on this page (${origins.join(", ")}): use the card icon in each.`,
    attrs: { "data-testid": "inline-card-elsewhere" },
  });
}

function draw(): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  const pick = el(
    "select",
    {
      class: "c-input",
      attrs: { "aria-label": "Card", "data-testid": "inline-card-pick" },
      on: {
        change: (e: Event) => {
          if (!current) return;
          st.index = (e.target as HTMLSelectElement).selectedIndex;
          ask();
        },
      },
    },
    ...ctx.cards.map((r) => el("option", { text: pickLabel(r) })),
  );
  pick.selectedIndex = st.index;
  const r = ctx.cards[st.index];
  const list = el("dl", { class: "inl-id-rows", attrs: { "data-testid": "inline-card-preview" } });
  if (st.rows) {
    for (const row of st.rows) {
      list.append(el("dt", { text: row.label || CC_LABEL[row.cc], attrs: { title: row.label } }));
      if (row.skip) {
        list.append(el("dd", { class: "skip", text: CARD_SKIP_TEXT[row.skip], attrs: { "data-testid": "inline-card-skip", "data-skip": row.skip } }));
      } else if (row.cc === "cc_cvc") {
        const box = el("input", { attrs: { type: "checkbox", "aria-label": "Fill the security code", "data-testid": "inline-card-cvc" } });
        box.checked = st.cvcTicked;
        box.addEventListener("change", () => {
          st.cvcTicked = box.checked;
        });
        list.append(el("dd", {}, el("label", { class: "inl-card-cvc" }, box, el("span", { text: ` ${row.display}`, attrs: { "data-testid": "inline-card-value", "data-cc": row.cc } }))));
      } else {
        list.append(el("dd", { text: row.display, attrs: { "data-testid": "inline-card-value", "data-cc": row.cc } }));
      }
    }
  }
  const expired = st.rows !== null && (st.expired || (r !== undefined && cardExpired(r.expMonth, r.expYear, Date.now())))
    ? el("p", { class: "inl-id-where", text: `Expired ${r ? expiryText(r.expMonth, r.expYear) : ""}`.trim(), attrs: { "data-testid": "inline-card-expired" } })
    : null;
  const where = ctx.frameOrigin ? el("p", { class: "inl-id-where", text: `Fills into ${ctx.frameOrigin}`, attrs: { "data-testid": "inline-card-frame" } }) : null;
  const fill = el("button", {
    class: "c-btn sm pri",
    text: "Fill",
    attrs: { type: "button", "data-testid": "inline-card-fill" },
    on: {
      click: (e: Event) => {
        if (!current || !r || !st.rows || !st.fillable) return;
        const fields = fillFields(st.rows, st.cvcTicked);
        if (fields.length === 0) return;
        ui.send(e, { type: "inline.cardFill", vaultId: r.vaultId, itemId: r.itemId, fields }, "Confirm it's you…");
      },
    },
  });
  fill.disabled = !st.fillable;
  replace(ui.root, ui.header(), el("div", { class: "inl-id-bar" }, pick), where, expired, list, elsewhereLine(ctx), el("div", { class: "inl-id-actions" }, fill, ui.back ? backButton(ui) : null), ui.note);
}

/** The worker's `inline.cardPreview` answer. */
export function onCardPreview(msg: Record<string, unknown>, errorText: (code: string) => string): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  if (msg["ok"] !== true) {
    ui.note.textContent = errorText(isStr(msg["error"], 64) ? msg["error"] : "unavailable");
    st.rows = [];
    st.fillable = false;
    draw();
    return;
  }
  const r = ctx.cards[st.index];
  if (!r || msg["vault_id"] !== r.vaultId || msg["item_id"] !== r.itemId) return;
  const p = parseCardPreview({ rows: msg["rows"], expired: msg["expired"], fillable: msg["fillable"] });
  if (!p) return;
  st.rows = [...p.rows];
  st.expired = p.expired;
  st.fillable = p.fillable;
  ui.note.textContent = p.rows.length === 0 ? "Nothing of this card fits these fields." : p.rows.some((x) => x.skip === "bad_number") ? CARD_SKIP_TEXT.bad_number : "";
  draw();
}

/** Whether the card view is showing (the iframe routes `inline.result` texts for it). */
export function cardShowing(): boolean {
  return current !== null;
}

export function leaveCard(): void {
  current = null;
}
