// Custom form recipes in the page (docs/spec/form-fill.md §14, phase F5). Content script side, only on
// our worker's request and only for the toolbar popup (no icon in the page):
//
// - `recipe.probe`: whether this frame has a form at all: counts, no label and no value;
// - `recipe.where`: the frame's record for the core's plan; its elements are kept, so the fill can
//   require the very same ones;
// - `recipe.values` ("Save this form as a recipe"): the record and what the fields of one form hold: the
//   form the owner used last, else the one with the most filled-in fields. Password inputs and what
//   the classifier calls a password, code, card or ID number stay here; the core makes the full cut;
// - `recipe.apply`: the previewed values into those elements only: origin re-check, re-scan,
//   re-classify, every field the same element, visible and uncovered (F0), else nothing.

import * as platform from "../platform/index.js";
import { isIdNumberType } from "../shared/identity.js";
import { MAX_RECIPE_TEXT, type RecipeApply, type RecipeFieldValue } from "../shared/recipe.js";
import { MAX_RECORD_JSON, classes } from "./classify.js";
import { checkField } from "./fill-visibility.js";
import { type PageRecord, type Scan, buildScan, isCandidate } from "./form-record.js";
import { type Control, deepControls, isUsable } from "./inputs.js";
import { isTrustedControl } from "./provenance.js";
import { type WriteOutcome, writeFields } from "./write-fields.js";

export type RecipeFillResult = WriteOutcome["result"] | "origin_changed" | "no_field" | "page_changed";

/** What a field holds, as the owner reads it: a select's option text. */
function shownValue(c: Control): string {
  if (c instanceof HTMLSelectElement) return c.value === "" ? "" : (c.selectedOptions[0]?.text ?? "").replace(/\s+/g, " ").trim();
  return c.value.trim();
}

/** A field no recipe reads or writes, as far as this frame can tell (the core decides). */
function guarded(c: Control): boolean {
  if (c instanceof HTMLInputElement && c.type.toLowerCase() === "password") return true;
  const t = classes.typeOf(c);
  if (t === "current_password" || t === "new_password" || t === "confirm_password" || t === "otp") return true;
  const cc = classes.rawCcOf(c);
  if (cc !== undefined && cc !== null) return true;
  const id = classes.rawIdOf(c)?.id ?? null;
  return id !== null && isIdNumberType(id);
}

export class RecipeFeature {
  /** The field the owner used last (trusted events only: a page can't steer it). */
  private last: { readonly el: WeakRef<Control>; readonly at: number } | null = null;
  /** The elements of the last `recipe.where`, group by group. */
  private preview: ReadonlyArray<readonly Control[]> | null = null;

  constructor(private readonly refresh: (scan: Scan) => Promise<boolean> = (scan) => classes.refresh(scan, { force: true })) {}

  /** Call once per frame. */
  track(): void {
    const used = (e: Event): void => {
      const t = e.composedPath()[0];
      if (!e.isTrusted) return;
      if (t instanceof HTMLInputElement || t instanceof HTMLSelectElement || t instanceof HTMLTextAreaElement) this.last = { el: new WeakRef(t), at: Date.now() };
    };
    for (const type of ["input", "change", "pointerdown"]) window.addEventListener(type, used, true);
  }

  private lastField(): Control | null {
    const c = this.last?.el.deref();
    return c?.isConnected ? c : null;
  }

  /** `recipe.probe`: the counts, or null when the frame has no form. */
  probe(): { fields: number; filled: number; used: number | null } | null {
    const all = deepControls(document).filter((c) => isCandidate(c) && !(c instanceof HTMLInputElement && c.type.toLowerCase() === "password") && isUsable(c));
    if (all.length === 0) return null;
    // A select shows some option from the start: it counts once the owner chose it.
    const filled = all.filter((c) => (c instanceof HTMLSelectElement ? isTrustedControl(c) : c.value.trim() !== "")).length;
    return { fields: Math.min(all.length, 200), filled: Math.min(filled, 200), used: this.lastField() ? this.last!.at : null };
  }

  /** `recipe.where`. */
  where(): { record: PageRecord } | null {
    this.preview = null;
    const scan = buildScan(document);
    if (scan.record.groups.length === 0 || JSON.stringify(scan.record).length > MAX_RECORD_JSON) return null;
    this.preview = scan.inputs.map((g) => [...g]);
    return { record: scan.record };
  }

  /** `recipe.values`. `from`: the field whose form it is, when the caller knows it. */
  async values(from: Control | null = this.lastField()): Promise<{ record: PageRecord; values: RecipeFieldValue[] } | null> {
    const scan = buildScan(document);
    if (scan.record.groups.length === 0 || JSON.stringify(scan.record).length > MAX_RECORD_JSON) return null;
    await this.refresh(scan);
    const byGroup = scan.inputs.map((controls, group) => {
      const out: RecipeFieldValue[] = [];
      controls.forEach((c, field) => {
        if (!scan.record.groups[group]!.fields[field]!.visible || guarded(c)) return;
        const v = checkField(c, false);
        if (v !== "ok" && v !== "field_offscreen") return;
        const value = shownValue(c);
        if (value !== "" && Array.from(value).length <= MAX_RECIPE_TEXT) out.push({ group, field, value });
      });
      return out;
    });
    const used = from ? scan.inputs.findIndex((g) => g.includes(from)) : -1;
    let pick = used >= 0 && byGroup[used]!.length > 0 ? used : 0;
    if (pick !== used) byGroup.forEach((v, g) => (pick = v.length > byGroup[pick]!.length ? g : pick));
    return { record: scan.record, values: byGroup[pick]! };
  }

  /** `recipe.apply` (§14.3). */
  async apply(m: RecipeApply): Promise<{ readonly result: RecipeFillResult; readonly skipped: number }> {
    const els = this.preview;
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    if (!els || m.writes.length === 0) return { result: "no_field", skipped: 0 };
    // The page may have changed since the preview: scan and classify again before anything is written.
    const scan = buildScan(document);
    await this.refresh(scan);
    if (m.origin !== location.origin) return { result: "origin_changed", skipped: 0 };
    const targets = [];
    for (const w of m.writes) {
      const el = els[w.group]?.[w.field];
      if (!el || scan.inputs[w.group]?.[w.field] !== el || !scan.record.groups[w.group]!.fields[w.field]!.visible || guarded(el)) return { result: "page_changed", skipped: 0 };
      targets.push({ el, value: w.value, option: w.option });
    }
    const out = writeFields(targets);
    if (out.result === "filled") this.preview = null;
    return out;
  }
}

/** The answer to a probe, as its own message: the worker then knows the frame from the browser. */
export async function reportForm(probeId: string, f: { fields: number; filled: number; used: number | null }): Promise<void> {
  try {
    await platform.sendMessage({ type: "content.recipeForm", probeId, ...f });
  } catch {
    // The worker is gone: the popup simply lists nothing.
  }
}
