// F3 identity views of the inline iframe (docs/spec/form-fill.md §11.3, §11.6): the identity picker
// and preview (label → value per field, skipped rows with the reason, ID-number rows pointing at their
// own button), Fill; and, on an ID-number field, "Fill <number> · <identity>" rows (PIN / MP). Values
// come from the worker over our port and are shown only here (an extension-origin document, DC-7).

import { el, replace } from "../shared/dom.js";
import { ID_NUMBER_LABEL, SKIP_TEXT, type IdNumberType, type PlanRow, isIdNumberType, parseIdentityRows, parsePlan } from "../shared/identity.js";
import { isInt, isObj, isStr } from "../shared/validate.js";

export interface IdentityContext {
  readonly fieldId: string;
  readonly idNumber: boolean;
  /** The frame's origin when it differs from the top page's (the preview names it). */
  readonly frameOrigin: string | null;
  readonly https: boolean;
  readonly identities: ReturnType<typeof parseIdentityRows> & object;
  readonly default: number;
}

export function parseIdentityContext(v: unknown): IdentityContext | null {
  if (!isObj(v) || !isStr(v["field_id"], 32) || typeof v["id_number"] !== "boolean") return null;
  const rows = parseIdentityRows(v["identities"] ?? []);
  if (!rows) return null;
  const def = isInt(v["default"], 0, rows.length) ? v["default"] : 0;
  return {
    fieldId: v["field_id"],
    idNumber: v["id_number"],
    frameOrigin: isStr(v["frame_origin"], 2048, 1) ? v["frame_origin"] : null,
    https: v["https"] !== false,
    identities: rows,
    default: def,
  };
}

export interface IdentityUi {
  readonly root: HTMLElement;
  readonly header: () => HTMLElement;
  readonly note: HTMLElement;
  /** Posts to the worker if the click may count (trusted, visible ≥ 500 ms, not busy); false otherwise. */
  readonly send: (e: Event, m: Record<string, unknown>, busyText: string) => boolean;
  /** "Back" to the login list, when the iframe came from there. */
  readonly back: (() => void) | null;
}

interface PreviewState {
  index: number;
  email: number;
  phone: number;
  emails: string[];
  phones: string[];
  rows: PlanRow[] | null;
}

let current: { ui: IdentityUi; ctx: IdentityContext; st: PreviewState } | null = null;

function message(ui: IdentityUi, text: string, testid: string): void {
  replace(ui.root, ui.header(), el("p", { class: "inl-msg c-muted", text, attrs: { "data-testid": testid } }), ui.back ? backButton(ui) : null);
}

function backButton(ui: IdentityUi): HTMLElement {
  return el("button", { class: "inl-fix", text: "Back", attrs: { type: "button", "data-testid": "inline-identity-back" }, on: { click: (e: Event) => e.isTrusted && ui.back?.() } });
}

/** The identity view for a field (preview, or the ID-number rows). */
export function showIdentity(ui: IdentityUi, ctx: IdentityContext): void {
  if (!ctx.https) return message(ui, "Identities fill only on https pages.", "inline-identity-http");
  if (ctx.identities.length === 0) return message(ui, "No identities saved. Add one in the desktop app.", "inline-identity-empty");
  if (ctx.idNumber && isIdNumberType(ctx.fieldId)) return idNumberView(ui, ctx, ctx.fieldId);
  current = { ui, ctx, st: { index: ctx.default, email: 0, phone: 0, emails: [], phones: [], rows: null } };
  draw();
  ask();
}

function idNumberView(ui: IdentityUi, ctx: IdentityContext, kind: IdNumberType): void {
  current = null;
  const rows = ctx.identities.map((r) =>
    el(
      "button",
      {
        class: "c-row inl-row",
        attrs: { type: "button", "data-testid": "inline-identity-id" },
        on: { click: (e: Event) => void ui.send(e, { type: "inline.identityIdFill", vaultId: r.vaultId, itemId: r.itemId }, "Confirm it's you…") },
      },
      el("span", { class: "c-row-text" }, el("span", { class: "c-row-t title", text: `Fill ${ID_NUMBER_LABEL[kind]}` }), el("span", { class: "c-row-s", text: r.title })),
    ),
  );
  replace(ui.root, ui.header(), where(ctx), el("div", { class: "c-rows inl-list" }, ...rows), ui.note);
}

function where(ctx: IdentityContext): HTMLElement | null {
  return ctx.frameOrigin ? el("p", { class: "inl-id-where", text: `Fills into ${ctx.frameOrigin}`, attrs: { "data-testid": "inline-identity-frame" } }) : null;
}

function ask(): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  const r = ctx.identities[st.index];
  if (!r) return;
  st.rows = null;
  draw();
  ui.send(new Event("x"), { type: "inline.identityPlan", vaultId: r.vaultId, itemId: r.itemId, choice: { email: st.email, phone: st.phone } }, "");
}

function draw(): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  const pick = el(
    "select",
    {
      class: "c-input",
      attrs: { "aria-label": "Identity", "data-testid": "inline-identity-pick" },
      on: {
        change: (e: Event) => {
          if (!current) return;
          st.index = (e.target as HTMLSelectElement).selectedIndex;
          st.email = 0;
          st.phone = 0;
          ask();
        },
      },
    },
    ...ctx.identities.map((r) => el("option", { text: r.title })),
  );
  pick.selectedIndex = st.index;
  const bar = el("div", { class: "inl-id-bar" }, pick);
  const picker = (list: string[], at: number, label: string, set: (i: number) => void): HTMLSelectElement | null => {
    if (list.length < 2) return null;
    const s = el("select", { class: "c-input", attrs: { "aria-label": label, "data-testid": `inline-identity-${label.toLowerCase()}` }, on: { change: (e: Event) => (set((e.target as HTMLSelectElement).selectedIndex), ask()) } }, ...list.map((x) => el("option", { text: x })));
    s.selectedIndex = at;
    return s;
  };
  const em = picker(st.emails, st.email, "E-mail", (i) => (st.email = i));
  const ph = picker(st.phones, st.phone, "Phone", (i) => (st.phone = i));
  if (em) bar.append(em);
  if (ph) bar.append(ph);
  const list = el("dl", { class: "inl-id-rows", attrs: { "data-testid": "inline-identity-preview" } });
  if (st.rows) {
    for (const row of st.rows) {
      list.append(el("dt", { text: row.label || "Field", attrs: { title: row.label } }));
      if (row.skip) list.append(el("dd", { class: "skip", text: SKIP_TEXT[row.skip], attrs: { "data-testid": "inline-identity-skip", "data-skip": row.skip } }));
      else list.append(el("dd", { text: row.value ?? "", attrs: { "data-testid": "inline-identity-value", "data-id": row.id } }));
    }
  }
  const r = ctx.identities[st.index];
  const fillable = st.rows?.some((x) => x.value !== null && x.skip === null) === true;
  const fill = el("button", {
    class: "c-btn sm pri",
    text: "Fill",
    attrs: { type: "button", "data-testid": "inline-identity-fill" },
    on: {
      click: (e: Event) => {
        if (!r || !fillable) return;
        ui.send(e, { type: "inline.identityFill", vaultId: r.vaultId, itemId: r.itemId, choice: { email: st.email, phone: st.phone } }, "Filling…");
      },
    },
  });
  fill.disabled = !fillable;
  replace(ui.root, ui.header(), bar, where(ctx), list, el("div", { class: "inl-id-actions" }, fill, ui.back ? backButton(ui) : null), ui.note);
}

/** The worker's `inline.identityPlan` answer. */
export function onPlan(msg: Record<string, unknown>, errorText: (code: string) => string): void {
  if (!current) return;
  const { ui, ctx, st } = current;
  if (msg["ok"] !== true) {
    const code = isStr(msg["error"], 64) ? msg["error"] : "unavailable";
    ui.note.textContent = code === "reauth_in_popup" ? "This identity is marked sensitive: confirm with your master password in the toolbar button." : errorText(code);
    st.rows = [];
    draw();
    return;
  }
  const r = ctx.identities[st.index];
  if (!r || msg["vault_id"] !== r.vaultId || msg["item_id"] !== r.itemId) return;
  const rows = parsePlan(msg["rows"]);
  if (!rows) return;
  const list = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => isStr(x, 1024)).slice(0, 32) : []);
  st.rows = rows;
  st.emails = list(msg["emails"]);
  st.phones = list(msg["phones"]);
  ui.note.textContent = rows.length === 0 ? "Nothing of this identity fits these fields." : "";
  draw();
}

/** Forget the preview (another view took the iframe). */
export function leaveIdentity(): void {
  current = null;
}
