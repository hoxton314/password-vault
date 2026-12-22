// Popup F5 custom form recipes (docs/spec/form-fill.md §14), the only place they start:
//
// - "Form recipes" on a page with a form: the recipes of its host, then the profiles; "Fill" shows the
//   preview here first (label → value, and why a row is skipped), and fills exactly that;
// - "Save this form as a recipe": the form's fields and values with a tick each, a title, and "Only on
//   <host>"; a value that equals a saved item's follows that item ("From <item>"). Nothing is written
//   before Save.
//
// A sensitive recipe asks for the master password first: here standalone (DC-7), in the desktop's own
// prompt when paired.

import { request } from "../shared/client.js";
import { el, errorText, replace } from "../shared/dom.js";
import { secretBytes } from "../shared/messages.js";
import { MAX_RECIPE_TITLE, RECIPE_SKIP_TEXT, type RecipeRow, type RecipeSkip, parseRecipeRows } from "../shared/recipe.js";
import { isB64Url, isObj, isStr } from "../shared/validate.js";
import { btn, note } from "./ui.js";

/** While a preview or a draft is open, the worker (which holds it) must not be stopped as idle. */
const KEEP_MS = 20_000;

interface PreviewView {
  readonly documentId: string;
  readonly vaultId: string;
  readonly itemId: string;
  readonly host: string;
  readonly rows: ReadonlyArray<{ readonly label: string; readonly value: string | null; readonly skip: RecipeSkip | null }>;
}

type Row = RecipeRow & { readonly documentId: string };

function recipeError(code: string): string {
  switch (code) {
    case "unsupported":
      return "The desktop app on this computer needs an update for form recipes.";
    case "not_https":
      return "Form recipes work on https pages only.";
    case "too_many":
      return "A recipe holds at most 64 fields.";
    case "origin_mismatch":
      return "This recipe is for another site.";
    case "not_writable":
      return "That vault can't be written to.";
    case "field_hidden":
    case "field_covered":
    case "field_transparent":
    case "field_offscreen":
    case "field_too_small":
      return "A field of the form is hidden or covered. Nothing was filled.";
    default:
      return errorText(code);
  }
}

function parsePreview(v: unknown): PreviewView | null {
  if (!isObj(v) || !isStr(v["document_id"], 64, 1) || !isB64Url(v["vault_id"], 64) || !isB64Url(v["item_id"], 64) || !isStr(v["host"], 512) || !Array.isArray(v["rows"])) return null;
  const rows: Array<PreviewView["rows"][number]> = [];
  for (const r of v["rows"] as unknown[]) {
    if (!isObj(r) || !isStr(r["label"], 512) || (r["value"] !== null && !isStr(r["value"], 8192)) || (r["skip"] !== null && !(isStr(r["skip"], 32) && Object.hasOwn(RECIPE_SKIP_TEXT, r["skip"])))) return null;
    rows.push({ label: r["label"], value: r["value"], skip: r["skip"] as RecipeSkip | null });
  }
  return { documentId: v["document_id"], vaultId: v["vault_id"], itemId: v["item_id"], host: v["host"], rows };
}

export function recipePanels(): HTMLElement[] {
  const list = el("section", { class: "p-identities", attrs: { "aria-label": "Form recipes", "data-testid": "recipes" } });
  const save = el("section", { class: "p-save", attrs: { "aria-label": "Save this form as a recipe", "data-testid": "recipe-save" } });
  void load(list, save);
  return [list, save];
}

function keepAwake(node: HTMLElement): void {
  const t = setInterval(() => {
    if (node.isConnected) void request({ type: "state.get" });
    else clearInterval(t);
  }, KEEP_MS);
}

async function load(list: HTMLElement, save: HTMLElement): Promise<void> {
  const r = await request({ type: "tab.recipes" });
  const v = r.ok && isObj(r.result) && r.result["form"] === true ? r.result : null;
  const rows = v ? parseRecipeRows(v["recipes"]) : null;
  if (!v || !rows || !isStr(v["host"], 512) || !isStr(v["document_id"], 64, 1)) return;
  const docs = (v["recipes"] as unknown[]).map((x) => (isObj(x) && isStr(x["document_id"], 64, 1) ? x["document_id"] : ""));
  const recipes: Row[] = rows.map((x, i) => ({ ...x, documentId: docs[i]! })).filter((x) => x.documentId !== "");
  drawList(list, recipes);
  if (v["can_save"] === true) drawSaveButton(save, v["document_id"], v["host"]);
  // Made just before the popup closed (the desktop's prompt took the focus): shown again.
  const p = parsePreview(v["preview"]);
  const of = p && recipes.find((x) => x.vaultId === p.vaultId && x.itemId === p.itemId);
  if (p && of) drawPreview(list, recipes, of, p);
}

function drawList(box: HTMLElement, recipes: readonly Row[], said?: HTMLElement): void {
  if (recipes.length === 0) return replace(box);
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "recipe-msg" } });
  replace(
    box,
    el("h2", { class: "p-sec-t", text: "Form recipes" }),
    ...recipes.map((r) =>
      el(
        "div",
        { class: "c-row p-id-row", attrs: { "data-testid": "recipe-row" } },
        el("span", { class: "c-row-text" }, el("span", { class: "c-row-t", text: r.title }), el("span", { class: "c-row-s", text: `${r.site ?? "Any site"} · ${r.fieldCount} ${r.fieldCount === 1 ? "field" : "fields"}` })),
        btn("Fill…", "recipe-open", () => void preview(box, recipes, r, msg), "pri"),
      ),
    ),
    said ?? null,
    msg,
  );
}

async function preview(box: HTMLElement, recipes: readonly Row[], r: Row, msg: HTMLElement): Promise<void> {
  msg.classList.remove("dng");
  msg.textContent = r.sensitive ? "Confirm it's you…" : "Reading the form…";
  const res = await request({ type: "recipe.preview", vaultId: r.vaultId, itemId: r.itemId, documentId: r.documentId });
  const p = res.ok ? parsePreview(res.result) : null;
  if (p) return drawPreview(box, recipes, r, p);
  const code = res.ok ? "bad_reply" : res.error;
  if (code === "reauth_required") return drawPassword(box, recipes, r);
  msg.textContent = recipeError(code);
  msg.classList.add("dng");
}

/** Standalone, a sensitive recipe (D24): the master password, for this one use. */
function drawPassword(box: HTMLElement, recipes: readonly Row[], r: Row): void {
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "recipe-msg" } });
  const mp = el("input", { class: "c-input secret", attrs: { type: "password", autocomplete: "current-password", "aria-label": "Master password", placeholder: "Master password", "data-testid": "recipe-mp" } });
  const go = (): void => {
    const v = mp.value;
    mp.value = "";
    if (!v) return;
    const bytes = secretBytes(v);
    const sent = request({ type: "vault.reauth", vaultId: r.vaultId, itemId: r.itemId, mp: bytes });
    bytes.fill(0);
    void sent.then((x) => {
      if (x.ok) return void preview(box, recipes, r, msg);
      msg.textContent = errorText(x.error);
      msg.classList.add("dng");
    });
  };
  replace(
    box,
    el(
      "form",
      { class: "c-surf p-save-card", on: { submit: (e: Event) => (e.preventDefault(), go()) } },
      el("strong", { class: "p-save-t", text: "Confirm it's you" }),
      el("span", { class: "p-save-s", text: `${r.title} is marked sensitive.` }),
      mp,
      el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "recipe-cancel", () => drawList(box, recipes), "quiet"), btn("Continue", "recipe-continue", go, "pri")),
      msg,
    ),
  );
  mp.focus();
}

function drawPreview(box: HTMLElement, recipes: readonly Row[], r: Row, p: PreviewView): void {
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "recipe-msg" } });
  const values = el("dl", { class: "p-recipe-rows", attrs: { "data-testid": "recipe-preview" } });
  for (const x of p.rows) {
    values.append(el("dt", { text: x.label }));
    values.append(x.value !== null && x.skip === null ? el("dd", { text: x.value, attrs: { "data-testid": "recipe-value" } }) : el("dd", { class: "c-muted", text: x.skip ? RECIPE_SKIP_TEXT[x.skip] : "Nothing to fill", attrs: { "data-skip": x.skip ?? "" } }));
  }
  const fill = btn("Fill", "recipe-fill", () => void go(), "pri");
  fill.disabled = !p.rows.some((x) => x.value && x.skip === null);
  const go = async (): Promise<void> => {
    fill.disabled = true;
    const res = await request({ type: "recipe.fill", vaultId: p.vaultId, itemId: p.itemId, documentId: p.documentId });
    if (res.ok) {
      const n = isObj(res.result) && typeof res.result["skipped"] === "number" ? res.result["skipped"] : 0;
      if (n === 0) return window.close();
      return drawList(box, recipes, note(`Filled, except ${n} ${n === 1 ? "field" : "fields"} the page changed meanwhile.`, "muted", "recipe-done"));
    }
    msg.textContent = recipeError(res.error);
    msg.classList.add("dng");
  };
  const card = el(
    "div",
    { class: "c-surf p-save-card" },
    el("strong", { class: "p-save-t", text: r.title }),
    el("span", { class: "p-save-s", text: `Into the form on ${p.host}`, attrs: { "data-testid": "recipe-host" } }),
    values,
    el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "recipe-cancel", () => drawList(box, recipes), "quiet"), fill),
    msg,
  );
  replace(box, card);
  keepAwake(card);
}

function drawSaveButton(box: HTMLElement, documentId: string, host: string, said?: HTMLElement): void {
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "recipe-draft-msg" } });
  replace(
    box,
    said ?? null,
    btn(
      "Save this form as a recipe",
      "recipe-draft",
      () =>
        void request({ type: "recipe.draft", documentId }).then((r) => {
          const v = r.ok && isObj(r.result) && Array.isArray(r.result["rows"]) ? (r.result["rows"] as unknown[]) : null;
          if (v) return drawDraft(box, documentId, host, v);
          msg.textContent = recipeError(r.ok ? "bad_reply" : r.error);
          msg.classList.add("dng");
        }),
      "quiet",
    ),
    msg,
  );
}

function drawDraft(box: HTMLElement, documentId: string, host: string, draft: readonly unknown[]): void {
  const msg = el("p", { class: "c-hint", attrs: { role: "status", "data-testid": "recipe-save-msg" } });
  const title = el("input", { class: "c-input", attrs: { type: "text", maxlength: String(MAX_RECIPE_TITLE), "aria-label": "Name", placeholder: `Form on ${host}`, "data-testid": "recipe-title" } });
  const only = el("input", { attrs: { type: "checkbox", "data-testid": "recipe-only" } });
  only.checked = true;
  const vaults = el("select", { class: "c-input p-select", attrs: { "aria-label": "Vault", "data-testid": "recipe-vault" } });
  vaults.hidden = true;
  const ticks: Array<{ row: number; on: HTMLInputElement; link: HTMLInputElement | null }> = [];
  const rows: HTMLElement[] = [];
  draft.forEach((x, row) => {
    if (!isObj(x) || !isStr(x["label"], 512) || !isStr(x["value"], 8192)) return;
    const on = el("input", { attrs: { type: "checkbox", "data-testid": `recipe-tick-${row}` } });
    on.checked = true;
    const link = isStr(x["link"], 1024) ? el("input", { attrs: { type: "checkbox", "data-testid": `recipe-link-${row}` } }) : null;
    if (link) {
      link.checked = true;
      on.addEventListener("change", () => (link.disabled = !on.checked));
    }
    ticks.push({ row, on, link });
    rows.push(
      el(
        "div",
        { class: "p-recipe-pick", attrs: { "data-testid": "recipe-draft-row" } },
        el("label", { class: "p-id-change" }, on, el("span", { text: `${x["label"]}: ${x["value"]}` })),
        link ? el("label", { class: "p-id-change p-recipe-link" }, link, el("span", { text: `From ${x["link"] as string}: follows the item when it changes` })) : null,
      ),
    );
  });
  const commit = async (): Promise<void> => {
    const picked = ticks.filter((t) => t.on.checked).map((t) => ({ row: t.row, link: t.link?.checked === true }));
    msg.classList.remove("dng");
    if (picked.length === 0) {
      msg.textContent = errorText("no_fields");
      return;
    }
    ok.disabled = true;
    const r = await request({ type: "recipe.save", documentId, title: title.value, siteOnly: only.checked, rows: picked, vaultId: !vaults.hidden && isB64Url(vaults.value, 64) ? vaults.value : null });
    ok.disabled = false;
    if (r.ok) return drawSaveButton(box, documentId, host, note("Recipe saved.", "safe", "recipe-saved"));
    if (r.error === "vault_choice_required") {
      const v = await request({ type: "save.vaults" });
      const all = v.ok && Array.isArray(v.result) ? (v.result as unknown[]) : [];
      replace(vaults, ...all.filter((x): x is Record<string, unknown> => isObj(x) && isB64Url(x["vault_id"], 64)).map((x) => el("option", { text: isStr(x["name"], 1024, 1) ? x["name"] : (x["vault_id"] as string), attrs: { value: x["vault_id"] as string } })));
      vaults.hidden = false;
      msg.textContent = "Choose the vault to save it in.";
      return;
    }
    msg.textContent = recipeError(r.error);
    msg.classList.add("dng");
  };
  const ok = btn("Save", "recipe-commit", () => void commit(), "pri");
  const card = el(
    "form",
    { class: "c-surf p-save-card", on: { submit: (e: Event) => (e.preventDefault(), void commit()) } },
    el("strong", { class: "p-save-t", text: "Save this form as a recipe" }),
    el("p", { class: "c-hint", text: "Passwords, codes, cards and ID numbers are never included." }),
    title,
    ...rows,
    el("label", { class: "p-id-change" }, only, el("span", { text: `Only on ${host}` })),
    vaults,
    el("div", { class: "c-hstack p-sheet-actions" }, btn("Cancel", "recipe-discard", () => drawSaveButton(box, documentId, host), "quiet"), ok),
    msg,
  );
  replace(box, card);
  keepAwake(card);
  title.focus();
}
