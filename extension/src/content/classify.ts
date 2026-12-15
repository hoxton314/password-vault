// The classifier's answers for this frame (docs/spec/form-fill.md §2): the content script sends each
// changed feature record (form-record.ts) to the service worker (`content.classify`), which has the
// offscreen WASM score it with pvault-core; the answers are cached per element here, so decisions that
// must be synchronous (a submit, a click, the generator) use the last answer. Words and weights live
// in the core only.

import * as platform from "../platform/index.js";
import { parseReply } from "../shared/messages.js";
import { type IdType, isIdType } from "../shared/identity.js";
import { type CcType, isCcType } from "../shared/card.js";
import { isObj } from "../shared/validate.js";
import type { Control, PageRecord, Scan } from "./form-record.js";

export type FieldType = "username" | "current_password" | "new_password" | "confirm_password" | "otp" | "other";
export type FormIntent = "login" | "signup" | "change_password" | "otp_step" | "address" | "payment" | "other";

const FIELD_TYPES: readonly string[] = ["username", "current_password", "new_password", "confirm_password", "otp", "other"];
const INTENTS: readonly string[] = ["login", "signup", "change_password", "otp_step", "address", "payment", "other"];

export interface Classification {
  readonly groups: ReadonlyArray<{
    readonly intent: FormIntent;
    readonly fields: readonly FieldType[];
    readonly corrected: readonly boolean[];
    /** F3 (form-fill.md §11.2): each field's identity type, null for none. */
    readonly ids: ReadonlyArray<IdType | null>;
    /** F3 (§11.5): an identity group (the identity offer appears on its identity fields). */
    readonly identity: boolean;
    /** F4 (form-fill.md §12.1): each field's card type, null for none. */
    readonly ccs: ReadonlyArray<CcType | null>;
    /** F4 (§12.2): a card group (the card offer appears on its card fields). */
    readonly card: boolean;
  }>;
  readonly submit: readonly boolean[];
}

/** The worker's answer, checked against the record it answers (same group and field counts). */
export function parseClassification(v: unknown, record: PageRecord): Classification | null {
  if (!isObj(v) || !Array.isArray(v["groups"]) || !Array.isArray(v["submit"])) return null;
  const gs = v["groups"] as unknown[];
  const submit = v["submit"] as unknown[];
  if (gs.length !== record.groups.length || submit.length !== record.buttons.length) return null;
  if (!submit.every((s) => typeof s === "boolean")) return null;
  const groups: Array<{ intent: FormIntent; fields: FieldType[]; corrected: boolean[]; ids: Array<IdType | null>; identity: boolean; ccs: Array<CcType | null>; card: boolean }> = [];
  for (let k = 0; k < gs.length; k++) {
    const g = gs[k];
    if (!isObj(g) || typeof g["intent"] !== "string" || !INTENTS.includes(g["intent"]) || !Array.isArray(g["fields"])) return null;
    const fs = g["fields"] as unknown[];
    if (fs.length !== record.groups[k]!.fields.length) return null;
    const fields: FieldType[] = [];
    const corrected: boolean[] = [];
    const ids: Array<IdType | null> = [];
    const ccs: Array<CcType | null> = [];
    for (const f of fs) {
      if (!isObj(f) || typeof f["type"] !== "string" || !FIELD_TYPES.includes(f["type"])) return null;
      fields.push(f["type"] as FieldType);
      // F2: set when an owner's correction decided the type (form-fill.md §10.3); a dev e2e marker only.
      corrected.push(f["corrected"] === true);
      // F3: absent = none; an unknown name is refused (the core and this build agree on the list).
      if (f["id"] !== undefined && !isIdType(f["id"])) return null;
      ids.push(f["id"] === undefined ? null : (f["id"] as IdType));
      // F4: the same for the card type.
      if (f["cc"] !== undefined && !isCcType(f["cc"])) return null;
      ccs.push(f["cc"] === undefined ? null : (f["cc"] as CcType));
    }
    if (g["identity"] !== undefined && typeof g["identity"] !== "boolean") return null;
    if (g["card"] !== undefined && typeof g["card"] !== "boolean") return null;
    groups.push({ intent: g["intent"] as FormIntent, fields, corrected, ids, identity: g["identity"] === true, ccs, card: g["card"] === true });
  }
  return { groups, submit: submit as boolean[] };
}

/** The record without its boxes: what decides whether a new answer is needed (the core reads no boxes). */
export function signature(r: PageRecord): string {
  return JSON.stringify(r, (k, v: unknown) => (k === "rect" ? undefined : v));
}

export type Ask = (record: PageRecord, fillId?: string) => Promise<unknown>;

async function askWorker(record: PageRecord, fillId?: string): Promise<unknown> {
  try {
    const r = parseReply(await platform.sendMessage(fillId === undefined ? { type: "content.classify", record } : { type: "content.classify", record, fillId }));
    return r?.ok ? r.result : null;
  } catch {
    return null;
  }
}

/** Records larger than this (JSON, UTF-16 units) aren't sent: the worker refuses them (form-fill.md §2). */
export const MAX_RECORD_JSON = 200 * 1024;

/** Per-element answers of the newest classification. */
export class FieldClasses {
  /** The type, with the input type the field had when it was classified. */
  private types = new WeakMap<Control, { readonly type: FieldType; readonly inputType: string }>();
  private intents = new WeakMap<Control, FormIntent>();
  private submits = new WeakMap<Element, boolean>();
  private corrected = new WeakMap<Control, boolean>();
  /** F3: the identity type (with the input type it had when classified) and the group's identity flag. */
  private ids = new WeakMap<Control, { readonly id: IdType | null; readonly inputType: string; readonly group: boolean }>();
  /** F4: the card type (with the input type it had when classified) and the group's card flag. */
  private ccs = new WeakMap<Control, { readonly cc: CcType | null; readonly inputType: string; readonly group: boolean }>();
  private last = "";
  /** A record too large to send: not tried again until the record changes. */
  private tooLarge = "";
  private inflight: Promise<boolean> | null = null;
  private inflightSig = "";
  /** Requests are numbered; an answer older than the newest applied one is dropped (review F1-2). */
  private seq = 0;
  private applied = 0;
  /**
   * F2: a fill's re-scan in flight (its item's corrections only, form-fill.md §10.4). Until it is
   * answered, no ordinary answer (every match's corrections) may replace it, whatever the page does.
   */
  private fillPending = 0;

  constructor(private readonly ask: Ask = askWorker) {}

  /**
   * The classifier's type for an input, or null (never classified, or its `type` changed since:
   * form-fill.md §7.4 fallback).
   */
  typeOf(i: Control): FieldType | null {
    const t = this.types.get(i);
    return t !== undefined && t.inputType === inputTypeOf(i) ? t.type : null;
  }

  /** The intent of the input's group, or null. */
  intentOf(i: Control): FormIntent | null {
    return this.intents.get(i) ?? null;
  }

  /**
   * F3: the identity type of a field in an identity group (form-fill.md §11.5), or null: not
   * classified, not in an identity group, or its `type` changed since.
   */
  idOf(i: Control): IdType | null {
    const t = this.ids.get(i);
    return t !== undefined && t.group && t.inputType === inputTypeOf(i) ? t.id : null;
  }

  /** F3: the field's identity type whatever its group (save capture reads it for identity groups only). */
  rawIdOf(i: Control): { readonly id: IdType | null; readonly group: boolean } | null {
    const t = this.ids.get(i);
    return t !== undefined && t.inputType === inputTypeOf(i) ? { id: t.id, group: t.group } : null;
  }

  /**
   * F4: the card type of a field in a card group (form-fill.md §12.2), or null: not classified, not in
   * a card group, or its `type` changed since.
   */
  ccOf(i: Control): CcType | null {
    const t = this.ccs.get(i);
    return t !== undefined && t.group && t.inputType === inputTypeOf(i) ? t.cc : null;
  }

  /** F4: the field's card type whatever its group (the forms e2e's accuracy report). */
  rawCcOf(i: Control): CcType | null | undefined {
    const t = this.ccs.get(i);
    return t !== undefined && t.inputType === inputTypeOf(i) ? t.cc : undefined;
  }

  /** F2: whether an owner's correction decided the input's type in the newest answer. */
  correctedOf(i: Control): boolean {
    return this.corrected.get(i) === true;
  }

  /** Whether a button's text reads like a submit (core), or null when it wasn't in a record. */
  submitOf(e: Element): boolean | null {
    return this.submits.get(e) ?? null;
  }

  /**
   * Classifies `scan` unless the same record was answered already. Resolves to true when the cached
   * answers changed. Never throws: no answer leaves the old ones (and the fallback) in place.
   * `force` (F2: `fill.reclassify`, a fill's re-scan) asks even for an answered record; `fillId` goes
   * along so the worker applies only that fill's item's corrections (form-fill.md §10.4).
   */
  refresh(scan: Scan, opts: { readonly force?: boolean; readonly fillId?: string } = {}): Promise<boolean> {
    if (opts.fillId !== undefined) return this.refreshForFill(scan, opts.fillId);
    // Nothing to classify (no visible candidate field): don't wake the offscreen document.
    if (scan.record.groups.length === 0) return Promise.resolve(false);
    const sig = signature(scan.record);
    if (sig === this.tooLarge) return Promise.resolve(false);
    const force = opts.force === true;
    if (!force && sig === this.last) return Promise.resolve(false);
    if (!force && this.inflight && sig === this.inflightSig) return this.inflight;
    if (sig.length > MAX_RECORD_JSON) {
      this.tooLarge = sig;
      return Promise.resolve(false);
    }
    const n = ++this.seq;
    this.inflightSig = sig;
    const p = (async () => {
      const c = parseClassification(await this.ask(scan.record), scan.record);
      if (!c || n < this.applied || this.fillPending > 0) return false;
      this.applied = n;
      this.last = sig;
      this.store(scan, c);
      return true;
    })();
    this.inflight = p;
    void p.finally(() => {
      if (this.inflight === p) this.inflight = null;
    });
    return p;
  }

  /**
   * F2: the classification a fill uses, with only that fill's item's corrections. Resolves to false
   * when no answer came (the fill then refuses: it must not run on another item's corrections). The
   * answer isn't cached as the record's (`last`): the next scan asks again with every match's.
   */
  private async refreshForFill(scan: Scan, fillId: string): Promise<boolean> {
    if (scan.record.groups.length === 0) return true;
    if (signature(scan.record) === this.tooLarge) return true;
    const n = ++this.seq;
    this.fillPending++;
    try {
      const c = parseClassification(await this.ask(scan.record, fillId), scan.record);
      if (!c) return false;
      this.applied = Math.max(this.applied, n);
      this.last = "";
      this.store(scan, c);
      return true;
    } finally {
      this.fillPending--;
    }
  }

  private store(scan: Scan, c: Classification): void {
    c.groups.forEach((g, gi) => {
      const fields = scan.record.groups[gi]!.fields;
      scan.inputs[gi]!.forEach((input, fi) => {
        this.types.set(input, { type: g.fields[fi]!, inputType: fields[fi]!.input_type });
        this.intents.set(input, g.intent);
        this.corrected.set(input, g.corrected[fi] === true);
        this.ids.set(input, { id: g.ids[fi] ?? null, inputType: fields[fi]!.input_type, group: g.identity });
        this.ccs.set(input, { cc: g.ccs[fi] ?? null, inputType: fields[fi]!.input_type, group: g.card });
      });
    });
    c.submit.forEach((s, bi) => this.submits.set(scan.buttons[bi]!, s));
  }
}

/** The record's `input_type` of a control (form-record.ts). */
export function inputTypeOf(i: Control): string {
  // By tag name (not instanceof): the same in any realm, and in the unit tests' fakes.
  const tag = typeof (i as { tagName?: unknown }).tagName === "string" ? i.tagName.toUpperCase() : "";
  return tag === "SELECT" ? "select" : tag === "TEXTAREA" ? "textarea" : String(i.type ?? "").toLowerCase();
}

/** The frame's one cache. */
export const classes = new FieldClasses();
