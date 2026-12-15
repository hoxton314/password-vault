// Popup F4 cards (docs/spec/form-fill.md §12.3, §12.5, §12.7):
//
// - a card fill waiting for the master password (standalone: every card fill, D70, with no reuse; DC-7:
//   the MP is never typed in the page);
// - the tab's pending "Save card" / "Update <card>" (the bar's fallback, and the only place a sensitive
//   card's update is confirmed, with the MP; P4A-2);
// - "Cards" for a page with a card form: title, brand •••• last4, expiry and Fill, which opens the
//   in-page preview in the top frame's card group only (a popup click is not inside a frame, D69);
//   card fields only in subframes get a hint to use the icon in the field.

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import {
  CARD_CHANGE_LABEL,
  CARD_SKIP_TEXT,
  CC_LABEL,
  CVC_TICKED_DEFAULT,
  type PreviewRow,
  expiryText,
  fillFields,
  maskedCard,
  parseCardPendingView,
  parseCardPreview,
  parseCardRows,
} from "../shared/card.js";
import { secretBytes } from "../shared/messages.js";
import { isB64Url, isObj, isStr } from "../shared/validate.js";
import { btn, note } from "./ui.js";

export function cardPanels(): HTMLElement[] {
  const pop = el("section", { class: "p-save", attrs: { "aria-label": "Fill a card", "data-testid": "card-popout" } });
  void popout(pop);
  const pend = el("section", { class: "p-save", attrs: { "aria-label": "Confirm card fill", "data-testid": "card-pending" } });
  const save = el("section", { class: "p-save", attrs: { "aria-label": "Save card", "data-testid": "card-save" } });
  const list = el("section", { class: "p-identities", attrs: { "aria-label": "Cards", "data-testid": "cards" } });
  void pending(pend);
  void pendingSave(save);
  void cards(list);
  return [pop, pend, save, list];
}

/**
 * F4 (D69, orchestrator 2026-11-22): the card preview of a payment frame too small for the inline
 * iframe, here in the toolbar popup or its own small window (`?card=<token>`). It names the frame's and
 * the top page's origins, shows the masked preview only, and Fill asks for the PIN (paired: the desktop
 * prompt) or the master password (standalone: typed here) every time; the values go to that frame alone.
 * The page closes itself after the fill or Cancel.
 */
async function popout(box: HTMLElement): Promise<void> {
  const t = new URLSearchParams(location.search).get("card");
  const r = await request({ type: "card.popout", token: t !== null && /^[0-9a-f]{32}$/.test(t) ? t : null });
  const v = r.ok && isObj(r.result) ? r.result : null;
  const rows = v ? parseCardRows(v["cards"]) : null;
  if (!v || !isStr(v["token"], 32, 32) || !rows || !isStr(v["frame_origin"], 2048) || !isStr(v["top_origin"], 2048)) return replace(box);
  const token = v["token"];
  const paired = v["paired"] === true;
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "card-popout-msg" } });
  if (rows.length === 0) return replace(box, el("div", { class: "c-surf p-save-card" }, el("strong", { class: "p-save-t", text: "No cards saved" }), el("p", { class: "c-hint", text: "Add one in the desktop app." })));
  let index = 0;
  let preview: { rows: PreviewRow[]; fillable: boolean } | null = null;
  let cvc = CVC_TICKED_DEFAULT;
  let busy = false;
  const mp = paired ? null : el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "card-popout-mp" } });
  const draw = (): void => {
    const pick = el("select", { class: "c-input p-select", attrs: { "aria-label": "Card", "data-testid": "card-popout-pick" } }, ...rows.map((c) => el("option", { text: [c.title, maskedCard(c.brand, c.last4), expiryText(c.expMonth, c.expYear)].filter((x) => x).join(" · ") })));
    pick.selectedIndex = index;
    pick.addEventListener("change", () => {
      index = pick.selectedIndex;
      void ask();
    });
    const list = el("dl", { class: "p-card-rows", attrs: { "data-testid": "card-popout-preview" } });
    for (const row of preview?.rows ?? []) {
      list.append(el("dt", { text: row.label || CC_LABEL[row.cc] }));
      if (row.skip) list.append(el("dd", { class: "c-muted", text: CARD_SKIP_TEXT[row.skip], attrs: { "data-skip": row.skip } }));
      else if (row.cc === "cc_cvc") {
        const b = el("input", { attrs: { type: "checkbox", "aria-label": "Fill the security code", "data-testid": "card-popout-cvc" } });
        b.checked = cvc;
        b.addEventListener("change", () => (cvc = b.checked));
        list.append(el("dd", {}, el("label", {}, b, el("span", { text: ` ${row.display}`, attrs: { "data-testid": "card-popout-value", "data-cc": row.cc } }))));
      } else list.append(el("dd", { text: row.display, attrs: { "data-testid": "card-popout-value", "data-cc": row.cc } }));
    }
    const fill = btn("Fill", "card-popout-fill", () => void go(), "pri");
    fill.disabled = !preview?.fillable;
    replace(
      box,
      el(
        "div",
        { class: "c-surf p-save-card" },
        el("strong", { class: "p-save-t", text: "Fill a card" }),
        el("span", { class: "p-save-s", text: `Into the payment field from ${v["frame_origin"] as string}`, attrs: { "data-testid": "card-popout-frame" } }),
        el("span", { class: "p-save-s", text: `On the page ${v["top_origin"] as string}`, attrs: { "data-testid": "card-popout-top" } }),
        pick,
        list,
        mp,
        el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "card-popout-cancel", () => void request({ type: "card.popoutCancel", token }).then(() => window.close()), "quiet"), fill),
        msg,
      ),
    );
  };
  const ask = async (): Promise<void> => {
    const c = rows[index]!;
    preview = null;
    draw();
    const res = await request({ type: "card.popoutPreview", token, vaultId: c.vaultId, itemId: c.itemId });
    const p = res.ok && isObj(res.result) ? parseCardPreview(res.result) : null;
    if (!p) {
      msg.textContent = errorText(res.ok ? "bad_reply" : res.error);
      return;
    }
    preview = { rows: [...p.rows], fillable: p.fillable };
    msg.textContent = p.rows.length === 0 ? "Nothing of this card fits this field." : p.expired ? `Expired ${expiryText(c.expMonth, c.expYear)}` : "";
    draw();
  };
  const go = async (): Promise<void> => {
    if (busy || !preview) return;
    const c = rows[index]!;
    const fields = fillFields(preview.rows, cvc);
    if (fields.length === 0) return;
    let bytes: number[] | null = null;
    if (mp) {
      const val = mp.value;
      mp.value = "";
      if (!val) {
        msg.textContent = errorText("reauth_required");
        return;
      }
      bytes = secretBytes(val);
    }
    busy = true;
    msg.textContent = paired ? "Confirm it's you on the computer…" : "Filling…";
    const sent = request({ type: "card.popoutFill", token, vaultId: c.vaultId, itemId: c.itemId, fields, mp: bytes });
    bytes?.fill(0);
    const res = await sent;
    busy = false;
    if (res.ok) {
      replace(box, note("Filled.", "safe", "card-popout-done"));
      setTimeout(() => window.close(), 300);
      return;
    }
    msg.textContent = res.error === "reauth_required" || res.error === "invalid_credentials" ? "The PIN or master password was not confirmed. Nothing was filled." : res.error === "frame_gone" || res.error === "page_changed" || res.error === "no_popout" ? "The payment field changed or is gone. Nothing was filled." : errorText(res.error);
    msg.classList.add("dng");
  };
  draw();
  await ask();
}

async function pending(box: HTMLElement): Promise<void> {
  const r = await request({ type: "card.pending" });
  const p = r.ok && isObj(r.result) ? r.result : null;
  if (!p || !isStr(p["title"], 1024) || !isStr(p["host"], 512)) return replace(box);
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  const mp = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "card-mp" } });
  const go = (): void => {
    const v = mp.value;
    mp.value = "";
    if (!v) return;
    const bytes = secretBytes(v);
    const sent = request({ type: "card.reauth", mp: bytes });
    bytes.fill(0);
    void sent.then((res) => {
      if (res.ok) replace(box, note("Filled.", "safe"));
      else {
        msg.textContent = errorText(res.error);
        msg.classList.add("dng");
      }
    });
  };
  replace(
    box,
    el(
      "form",
      { class: "c-surf p-save-card", on: { submit: (e: Event) => (e.preventDefault(), go()) } },
      el("strong", { class: "p-save-t", text: "Confirm it's you" }),
      el("span", { class: "p-save-s", text: `Fill ${p["title"]} on ${p["host"]}`, attrs: { "data-testid": "card-pending-what" } }),
      mp,
      el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "card-cancel", () => void request({ type: "card.cancel" }).then(() => replace(box)), "quiet"), btn("Continue", "card-continue", go, "pri")),
      msg,
    ),
  );
}

async function pendingSave(box: HTMLElement): Promise<void> {
  const r = await request({ type: "cardsave.pending" });
  const p = r.ok ? parseCardPendingView(r.result) : null;
  if (!p) return replace(box);
  const u = p.update;
  const sensitive = u?.sensitive === true;
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  const ticks: Array<[string, HTMLInputElement]> = [];
  const changes: HTMLElement[] = [];
  for (const c of u?.changes ?? []) {
    const b = el("input", { attrs: { type: "checkbox", "data-testid": `cardsave-change-${c.key}` } });
    b.checked = c.ticked;
    ticks.push([c.key, b]);
    const what = c.key === "cvv" ? "save the typed code" : c.old !== null ? `${c.old} → ${c.new}` : c.new;
    changes.push(el("label", { class: "p-id-change" }, b, el("span", { text: `${CARD_CHANGE_LABEL[c.key] ?? c.key}: ${what}` })));
  }
  let cvv: HTMLInputElement | null = null;
  if (p.kind === "new" && p.has_cvv) {
    cvv = el("input", { attrs: { type: "checkbox", "data-testid": "cardsave-cvv" } });
    cvv.checked = false;
    changes.push(el("label", { class: "p-id-change" }, cvv, el("span", { text: "Also save the security code" })));
  }
  const mp = sensitive ? el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "cardsave-mp" } }) : null;
  const vaults = el("select", { class: "c-input p-select", attrs: { "aria-label": "Vault", "data-testid": "cardsave-vault" } });
  vaults.hidden = true;
  const commit = (action: "new" | "update"): void => {
    let bytes: number[] | null = null;
    if (action === "update" && mp) {
      const v = mp.value;
      mp.value = "";
      if (!v) {
        msg.textContent = errorText("reauth_required");
        return;
      }
      bytes = secretBytes(v);
    }
    const accepted = action === "update" ? ticks.filter(([, x]) => x.checked).map(([k]) => k) : [];
    const vaultId = action === "new" && !vaults.hidden && isB64Url(vaults.value, 64) ? vaults.value : null;
    for (const b of Array.from(box.querySelectorAll("button"))) b.disabled = true;
    const sent = request({ type: "cardsave.commit", action, accepted, saveCvv: cvv?.checked === true, mp: bytes, vaultId });
    bytes?.fill(0);
    void sent.then((res) => {
      if (res.ok) return replace(box, note(action === "new" ? "Saved." : "Updated.", "safe"));
      for (const b of Array.from(box.querySelectorAll("button"))) b.disabled = false;
      if (res.error === "save_changed") return void pendingSave(box);
      if (res.error === "vault_choice_required") {
        void request({ type: "save.vaults" }).then((v) => {
          const list = v.ok && Array.isArray(v.result) ? v.result : [];
          replace(vaults, ...list.filter((x): x is Record<string, unknown> => isObj(x) && isB64Url(x["vault_id"], 64)).map((x) => el("option", { text: isStr(x["name"], 1024) && x["name"] ? x["name"] : (x["vault_id"] as string), attrs: { value: x["vault_id"] as string } })));
          vaults.hidden = false;
          msg.textContent = "Choose the vault to save it in.";
        });
        return;
      }
      msg.textContent = errorText(res.error);
      msg.classList.add("dng");
    });
  };
  const title = p.kind === "new" ? "Save this card?" : `Update ${u?.title ?? "the card"}?`;
  replace(
    box,
    el(
      "div",
      { class: "c-surf p-save-card", attrs: { "data-kind": p.kind, "data-sensitive": String(sensitive) } },
      el("strong", { class: "p-save-t", text: title }),
      el("span", { class: "p-save-s", text: [p.summary.card, p.summary.expiry].filter((x) => x).join(" · "), attrs: { "data-testid": "cardsave-summary" } }),
      p.summary.holder ? el("span", { class: "p-save-s", text: p.summary.holder }) : null,
      ...changes,
      sensitive ? el("p", { class: "c-hint", text: "This card is marked sensitive: enter your master password to update it." }) : null,
      mp,
      vaults,
      el(
        "div",
        { class: "c-hstack p-sheet-actions" },
        btn("Not now", "cardsave-dismiss", () => void request({ type: "cardsave.dismiss" }).then(() => replace(box, note("Not saved.", "safe"))), "quiet"),
        p.kind === "update" ? btn("Save as new", "cardsave-new", () => commit("new")) : null,
        btn(p.kind === "new" ? "Save" : "Update", "cardsave-commit", () => commit(p.kind === "new" ? "new" : "update"), "pri"),
      ),
      msg,
    ),
  );
}

async function cards(box: HTMLElement): Promise<void> {
  const r = await request({ type: "tab.cards" });
  const res = r.ok && isObj(r.result) ? r.result : null;
  const rows = res ? parseCardRows(res["cards"]) : null;
  if (!res || (res["form"] !== true && res["elsewhere"] !== true) || !rows || rows.length === 0) return replace(box);
  const top = res["form"] === true;
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  replace(
    box,
    el("h2", { class: "p-sec-t", text: "Cards" }),
    top ? null : el("p", { class: "c-hint", text: "The card fields are inside the payment form's own frames: click the card icon in the card field.", attrs: { "data-testid": "cards-hint" } }),
    ...rows.map((c) =>
      el(
        "div",
        { class: "c-row p-id-row", attrs: { "data-testid": "card-row" } },
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: c.title }), el("span", { class: "c-row-s", text: [maskedCard(c.brand, c.last4), expiryText(c.expMonth, c.expYear)].filter((x) => x).join(" · ") })),
        top
          ? btn(
              "Fill",
              "card-fill",
              () =>
                void request({ type: "tab.cardFill", vaultId: c.vaultId, itemId: c.itemId }).then((x) => {
                  if (x.ok) window.close();
                  else msg.textContent = errorText(x.error);
                }),
              "pri",
            )
          : null,
      ),
    ),
    msg,
  );
}
