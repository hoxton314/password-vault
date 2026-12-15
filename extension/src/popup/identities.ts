// Popup F3 identities (docs/spec/form-fill.md §11.3, §11.6, §11.7):
//
// - a step waiting for the master password (standalone: an ID-number fill, every time, or a sensitive
//   identity's preview; DC-7: the MP is never typed in the page);
// - the tab's pending "Save address" / "Update <identity>" (the bar's fallback, and the only place a
//   sensitive identity's update is confirmed, with the MP; P4A-2);
// - "Identities" for a page with an identity form: title, e-mail, city and Fill, which opens the
//   in-page preview on that identity (the popup never fills by itself).

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { CHANGE_LABEL, COUNTRY_CHOICES, ID_NUMBER_LABEL, isIdNumberType, parseIdentityRows } from "../shared/identity.js";
import { secretBytes } from "../shared/messages.js";
import { isB64Url, isObj, isStr } from "../shared/validate.js";
import { btn, note } from "./ui.js";

/** The sections; each fills itself or stays empty. */
export function identityPanels(): HTMLElement[] {
  const pend = el("section", { class: "p-save", attrs: { "aria-label": "Confirm identity fill", "data-testid": "identity-pending" } });
  const save = el("section", { class: "p-save", attrs: { "aria-label": "Save address", "data-testid": "identity-save" } });
  const list = el("section", { class: "p-identities", attrs: { "aria-label": "Identities", "data-testid": "identities" } });
  void pending(pend);
  void pendingSave(save);
  void identities(list);
  return [pend, save, list];
}

async function pending(box: HTMLElement): Promise<void> {
  const r = await request({ type: "identity.pending" });
  const p = r.ok && isObj(r.result) ? r.result : null;
  if (!p || !isStr(p["title"], 1024) || !isStr(p["host"], 512)) return replace(box);
  const what = isIdNumberType(p["field"]) ? `Fill ${ID_NUMBER_LABEL[p["field"]]} of ${p["title"]} on ${p["host"]}` : `Show ${p["title"]} for ${p["host"]}`;
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  const mp = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "identity-mp" } });
  const go = (): void => {
    const v = mp.value;
    mp.value = "";
    if (!v) return;
    const bytes = secretBytes(v);
    const sent = request({ type: "identity.reauth", mp: bytes });
    bytes.fill(0);
    void sent.then((res) => {
      if (res.ok) replace(box, note(isIdNumberType(p["field"]) ? "Filled." : "Shown in the page.", "safe"));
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
      el("span", { class: "p-save-s", text: what, attrs: { "data-testid": "identity-pending-what" } }),
      mp,
      el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "identity-cancel", () => void request({ type: "identity.cancel" }).then(() => replace(box)), "quiet"), btn("Continue", "identity-continue", go, "pri")),
      msg,
    ),
  );
}

async function pendingSave(box: HTMLElement): Promise<void> {
  const r = await request({ type: "idsave.pending" });
  const p = r.ok && isObj(r.result) ? r.result : null;
  if (!p || (p["kind"] !== "new" && p["kind"] !== "update") || !isObj(p["summary"])) return replace(box);
  const s = p["summary"];
  const u = isObj(p["update"]) ? p["update"] : null;
  const sensitive = u?.["sensitive"] === true;
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  const ticks: Array<[string, HTMLInputElement]> = [];
  const changes: HTMLElement[] = [];
  if (u && Array.isArray(u["changes"])) {
    for (const c of u["changes"] as unknown[]) {
      if (!isObj(c) || !isStr(c["key"], 32) || !isStr(c["new"], 2048)) continue;
      const box2 = el("input", { attrs: { type: "checkbox", "data-testid": `idsave-change-${c["key"]}` } });
      box2.checked = true;
      ticks.push([c["key"], box2]);
      const what = c["mode"] === "add" ? `+ ${c["new"]}` : isStr(c["old"], 2048) ? `${c["old"]} → ${c["new"]}` : c["new"];
      changes.push(el("label", { class: "p-id-change" }, box2, el("span", { text: `${CHANGE_LABEL[c["key"]] ?? c["key"]}: ${what}` })));
    }
  }
  const country = p["needs_country"] === true ? el("select", { class: "c-input p-select", attrs: { "aria-label": "Country", "data-testid": "idsave-country" } }, el("option", { text: "Country…", attrs: { value: "" } }), ...COUNTRY_CHOICES.map(([c, n]) => el("option", { text: n, attrs: { value: c } }))) : null;
  const mp = sensitive ? el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "idsave-mp" } }) : null;
  const vaults = el("select", { class: "c-input p-select", attrs: { "aria-label": "Vault", "data-testid": "idsave-vault" } });
  vaults.hidden = true;
  const commit = (action: "new" | "update"): void => {
    const c = country ? country.value || null : null;
    if (country && c === null) {
      msg.textContent = "Choose the country.";
      return;
    }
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
    const sent = request({ type: "idsave.commit", action, accepted, country: c, mp: bytes, vaultId });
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
  const title = p["kind"] === "new" ? "Save this address?" : `Update ${isStr(u?.["title"], 1024) ? u!["title"] : "the identity"}?`;
  replace(
    box,
    el(
      "div",
      { class: "c-surf p-save-card", attrs: { "data-kind": p["kind"], "data-sensitive": String(sensitive) } },
      el("strong", { class: "p-save-t", text: title }),
      isStr(s["name"], 2048) && s["name"] ? el("span", { class: "p-save-s", text: s["name"] }) : null,
      isStr(s["address"], 4096) && s["address"] ? el("span", { class: "p-save-s", text: s["address"], attrs: { "data-testid": "idsave-address" } }) : null,
      ...changes,
      sensitive ? el("p", { class: "c-hint", text: "This identity is marked sensitive: enter your master password to update it." }) : null,
      mp,
      country,
      vaults,
      el(
        "div",
        { class: "c-hstack p-sheet-actions" },
        btn("Not now", "idsave-dismiss", () => void request({ type: "idsave.dismiss" }).then(() => replace(box, note("Not saved.", "safe"))), "quiet"),
        p["kind"] === "update" ? btn("Save as new", "idsave-new", () => commit("new")) : null,
        btn(p["kind"] === "new" ? "Save" : "Update", "idsave-commit", () => commit(p["kind"] === "new" ? "new" : "update"), "pri"),
      ),
      msg,
    ),
  );
}

async function identities(box: HTMLElement): Promise<void> {
  const r = await request({ type: "tab.identities" });
  const res = r.ok && isObj(r.result) ? r.result : null;
  const rows = res ? parseIdentityRows(res["identities"]) : null;
  if (!res || res["form"] !== true || !rows || rows.length === 0) return replace(box);
  const msg = el("p", { class: "c-hint", attrs: { role: "status" } });
  replace(
    box,
    el("h2", { class: "p-sec-t", text: "Identities" }),
    ...rows.map((i) =>
      el(
        "div",
        { class: "c-row p-id-row", attrs: { "data-testid": "identity-row" } },
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: i.title }), el("span", { class: "c-row-s", text: [i.email, i.city].filter((x) => x).join(" · ") })),
        btn(
          "Fill",
          "identity-fill",
          () =>
            void request({ type: "tab.identityFill", vaultId: i.vaultId, itemId: i.itemId }).then((x) => {
              if (x.ok) window.close();
              else msg.textContent = errorText(x.error);
            }),
          "pri",
        ),
      ),
    ),
    msg,
  );
}
