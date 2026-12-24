// The content script's fill feature (url-matching §7.1, §8; TM-R25, TM-R27; DC-7, DC-8):
//
// - after each scan, tells the worker which fields this frame has (`content.fillState`; the worker
//   takes the frame's URL and documentId from the browser) and learns what to offer inline: nothing,
//   "locked", N plain matches, or the TOTP code after a login fill;
// - shows the trigger icon on a login/OTP field the user focused (a trusted pointerdown/keydown, never a
//   scripted focus), the same icon whatever the lock state or matches (P4A-3); a trusted click on the
//   visible icon opens the inline iframe (fill-inline.ts), which says what there is. Nothing is filled
//   on load or on focus;
// - executes `fill.apply` from our worker only: same origin as the match (DC-8), every target field
//   visible and uncovered (fill-visibility.ts), all or nothing; then acks with `content.fillAck`, whose
//   `sender.documentId` the worker checks.

import * as platform from "../platform/index.js";
import { type ContentRequest, type FillApply, parseFillApply, parseFillControl, parseReply } from "../shared/messages.js";
import { isObj, isStr } from "../shared/validate.js";
import { classes } from "./classify.js";
import { type DetectedFields, type LoginFields, NO_FIELDS, codeBoxes, detectFromScan } from "./detect.js";
import { buildScan } from "./form-record.js";
import { type FillResult, applyFill } from "./fill-apply.js";
import { InlineUi } from "./fill-inline.js";
import { setInPageTheme } from "./in-page-style.js";
import { type Offer, iconFor, parseOffer } from "./fill-offer.js";
import { PickMode } from "./pick-mode.js";
import { recentActivity } from "./provenance.js";
import { type IdentityField, IdentityFeature, identityFields } from "./identity.js";
import { parseIdentityApply, parseIdentityApplyOne } from "../shared/identity.js";
import { type CardField, CardFeature, cardFields, setCardCaptureLocked } from "./card.js";
import { type CcType, parseCardApply } from "../shared/card.js";
import type { Control } from "./form-record.js";
import { RecipeFeature, reportForm } from "./recipe.js";
import { parseRecipeApply, parseRecipeControl } from "../shared/recipe.js";

async function ask(req: ContentRequest): Promise<unknown> {
  try {
    const r = parseReply(await platform.sendMessage(req));
    return r?.ok ? r.result : null;
  } catch {
    return null;
  }
}

export class FillFeature {
  private fields: DetectedFields = NO_FIELDS;
  private offer: Offer | null = null;
  private reported = "";
  /** The field the inline iframe was opened for: an inline fill goes there. */
  private openedFor: HTMLInputElement | null = null;
  private readonly ui: InlineUi;
  /** Fields the user interacted with (P4A-3: the icon never answers a scripted focus). */
  private readonly touched = new WeakSet<HTMLInputElement>();
  /** F2: "Fix fields on this page" (pick-mode.ts). */
  private readonly pick = new PickMode((field) => void this.openTeach(field));
  /** F3: the identity fields of the last scan (form-fill.md §11.5) and the identity feature. */
  private idFields = new Map<Control, IdentityField>();
  private readonly identity = new IdentityFeature();
  /** F3: the identity field the user focused last (the popup's "Fill" opens the preview there). */
  private lastIdField: HTMLInputElement | null = null;
  /** F4: the card fields of the last scan (form-fill.md §12.2) and the card feature. */
  private ccFields = new Map<Control, CardField>();
  private readonly card = new CardFeature();
  /** F5: custom form recipes, on the toolbar popup's request only (form-fill.md §14). */
  private readonly recipe = new RecipeFeature();
  /** F4: the card field whose icon asked for the popup / window preview (frame too small, D69). */
  private popoutField: HTMLInputElement | null = null;

  constructor() {
    this.ui = new InlineUi({
      openToken: async () => {
        const r = await ask({ type: "content.inlineOpen" });
        return isObj(r) && isStr(r["token"], 64, 32) ? r["token"] : null;
      },
      onOpen: (field) => {
        this.openedFor = field;
      },
      onTooSmall: (field) => {
        // Only card fields: their preview may open in the toolbar popup or a small window (D69,
        // orchestrator 2026-11-22). Anything else fails closed as before.
        if (!this.ccFields.has(field)) return false;
        this.popoutField = field;
        void ask({ type: "content.cardPopout" });
        return true;
      },
    });
    this.recipe.track();
    document.addEventListener("focusin", (e) => this.onFocus(e), true);
    document.addEventListener(
      "pointerdown",
      (e) => {
        const t = e.composedPath()[0];
        if (!e.isTrusted || !(t instanceof HTMLInputElement)) return;
        this.touched.add(t);
        // Already focused (a scripted focus earlier): this click is what shows the icon.
        if (this.focused() === t && this.eligible(t)) this.ui.showIcon(t);
      },
      true,
    );
    document.addEventListener("focusout", () => setTimeout(() => this.onBlur(), 150), true);
  }

  /**
   * After each detection pass: types the fields with the classifier's last answers (or the fallback),
   * and asks the classifier about a changed record; its answer re-runs the decision (form-fill.md §2).
   */
  onScan(shadows?: ShadowRoot[]): DetectedFields {
    const scan = buildScan(document, shadows);
    this.update(detectFromScan(scan));
    void classes.refresh(scan).then((changed) => this.classified(scan, changed));
    return this.fields;
  }

  private classified(scan: ReturnType<typeof buildScan>, changed: boolean): void {
    // The answers are cached per element, so the newest scan is re-typed with them even when another
    // scan replaced the one that asked (F3: identity groups exist only once classified).
    if (changed) this.update(detectFromScan(this.fields.scan === NO_FIELDS.scan ? scan : this.fields.scan));
    if (__PVAULT_DEV__ && changed) {
      // e2e markers (dev only, P4A-4): each candidate's type (and F2's corrected flag), and a counter
      // of classifier answers.
      for (const [input, t] of detectFromScan(scan).types) {
        input.setAttribute("data-pvault-type", t);
        if (classes.correctedOf(input)) input.setAttribute("data-pvault-corrected", "");
        else input.removeAttribute("data-pvault-corrected");
      }
      // F3: each control's identity type in an identity group (dev only).
      for (const controls of scan.inputs) {
        for (const c of controls) {
          // F4: each control's card type in a card group (dev only).
          const cc = classes.ccOf(c);
          if (cc !== null) c.setAttribute("data-pvault-cc", cc);
          else c.removeAttribute("data-pvault-cc");
          const rawCc = classes.rawCcOf(c);
          if (rawCc !== undefined) c.setAttribute("data-pvault-rawcc", rawCc ?? "none");
          else c.removeAttribute("data-pvault-rawcc");
          const id = classes.idOf(c);
          if (id !== null) c.setAttribute("data-pvault-id", id);
          else c.removeAttribute("data-pvault-id");
          // The classifier's identity answer whatever the group (the forms e2e's accuracy report).
          const raw = classes.rawIdOf(c);
          if (raw) c.setAttribute("data-pvault-rawid", raw.id ?? "none");
          else c.removeAttribute("data-pvault-rawid");
        }
      }
      const d = document.documentElement.dataset;
      d["pvaultClassified"] = String(Number(d["pvaultClassified"] ?? "0") + 1);
    }
  }

  /**
   * F2 `fill.reclassify` (form-fill.md §10.4): a correction was added or removed, or the vault was
   * unlocked or locked; classify again even if the record didn't change. Its answer re-runs the
   * decision (and so the icon).
   */
  private reclassify(): void {
    const scan = buildScan(document);
    this.fields = { ...this.fields, scan };
    void classes.refresh(scan, { force: true }).then((changed) => this.classified(scan, changed));
  }

  /**
   * F3 `identity.open` (the popup's "Fill" on an identity, §11.6): the preview in the inline iframe on
   * the last-focused identity field, else the first visible one. Returns whether it opened.
   */
  private async openIdentity(): Promise<boolean> {
    const inputs = [...this.idFields.keys()].filter((c): c is HTMLInputElement => c instanceof HTMLInputElement && c.isConnected);
    const field = this.lastIdField && inputs.includes(this.lastIdField) ? this.lastIdField : (inputs[0] ?? null);
    if (!field) return false;
    this.openedFor = field;
    await this.ui.openOn(field, async () => {
      const r = await ask({ type: "content.inlineOpen", identity: true });
      return isObj(r) && isStr(r["token"], 64, 32) ? r["token"] : null;
    });
    return this.ui.isOpen;
  }

  /**
   * F4 `card.open` (the popup's "Fill" on a card, top frame only, §12.3): the preview in the inline
   * iframe on the first visible card field of this frame. Returns whether it opened.
   */
  private async openCard(): Promise<boolean> {
    const field = [...this.ccFields.keys()].find((c): c is HTMLInputElement => c instanceof HTMLInputElement && c.isConnected) ?? null;
    if (!field) return false;
    this.openedFor = field;
    await this.ui.openOn(field, async () => {
      const r = await ask({ type: "content.inlineOpen", card: true });
      return isObj(r) && isStr(r["token"], 64, 32) ? r["token"] : null;
    });
    return this.ui.isOpen;
  }

  /** F2 pick mode: the teach view in the inline iframe, on the picked field. */
  private async openTeach(field: HTMLInputElement): Promise<void> {
    this.openedFor = field;
    await this.ui.openOn(field, async () => {
      const r = await ask({ type: "content.inlineOpen", pick: true });
      return isObj(r) && isStr(r["token"], 64, 32) ? r["token"] : null;
    });
  }

  /**
   * F2 `fill.teachAnchor`: the frame's current record and where in it the field the inline iframe is
   * open for is, for the core to build the anchor (form-fill.md §10.1). Null when nothing is open or
   * the field is no longer a candidate.
   */
  private teachAnchor(): { record: unknown; group: number; field: number } | null {
    const target = this.ui.isOpen ? this.openedFor : null;
    if (!target) return null;
    const scan = buildScan(document);
    for (let gi = 0; gi < scan.inputs.length; gi++) {
      const fi = scan.inputs[gi]!.indexOf(target);
      if (fi >= 0) return scan.record.groups[gi]!.fields[fi]!.visible ? { record: scan.record, group: gi, field: fi } : null;
    }
    return null;
  }

  private update(fields: DetectedFields): void {
    this.fields = fields;
    this.idFields = identityFields(fields.scan);
    this.ccFields = cardFields(fields.scan);
    const login = this.hasLogin();
    const otp = this.fields.otp.length > 0;
    const identity = this.idFields.size > 0;
    const card = this.cardKinds();
    const sig = `${login}/${otp}/${identity}/${card.join(",")}/${this.fields.logins.length}/${this.fields.otp.length}/${this.fields.usernameSteps.length}`;
    if ((login || otp || identity || card.length > 0) && sig !== this.reported) {
      this.reported = sig;
      void this.report();
    }
    if (this.ui.anchor && !this.ui.anchor.isConnected) this.ui.close();
    if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLoginForms"] = String(this.fields.logins.length);
  }

  /** F4: the card types this frame's card groups have (sorted, unique), for `content.fillState`. */
  private cardKinds(): CcType[] {
    return [...new Set([...this.ccFields.values()].map((f) => f.cc))].sort();
  }

  private async report(): Promise<void> {
    const login = this.hasLogin();
    const otp = this.fields.otp.length > 0;
    const identity = this.idFields.size > 0;
    const card = this.cardKinds();
    if (!login && !otp && !identity && card.length === 0) return;
    // An identifier-only step and no login with a password field: fills here carry no password.
    const usernameOnly = !this.fields.logins.some((l) => l.kind === "current") && this.fields.usernameSteps.length > 0;
    // F3: `identity` only when there is an identity group (the message stays as before otherwise).
    const base = usernameOnly ? { type: "content.fillState" as const, login, otp, usernameOnly } : { type: "content.fillState" as const, login, otp };
    // F4: `card` only when there is a card group.
    const withId = identity ? { ...base, identity } : base;
    this.offer = parseOffer(await ask(card.length > 0 ? { ...withId, card } : withId));
    if (__PVAULT_DEV__) {
      // e2e markers (dev only): the offer as before, the theme on its own.
      const o = this.offer;
      document.documentElement.dataset["pvaultOffer"] = JSON.stringify(o ? { state: o.state, inline: o.inline, otp: o.otp } : null);
      if (o) document.documentElement.dataset["pvaultTheme"] = o.theme;
    }
    // F4: no card capture leaves a frame that knows the vault is locked (review L1).
    if (this.offer) setCardCaptureLocked(this.offer.state !== "unlocked");
    // The icon and our frames follow it (InlineUi restyles on the change).
    if (this.offer) setInPageTheme(this.offer.theme);
    this.refreshIcon();
  }

  /** A login to offer: a password field of a login, or an identifier-only step (form-fill.md §7.1). */
  private hasLogin(): boolean {
    return this.fields.logins.some((l) => l.kind === "current") || this.fields.usernameSteps.length > 0;
  }

  private kindOf(input: HTMLInputElement): "login" | "new" | "otp" | "identity" | "card" | null {
    if (this.fields.usernameSteps.includes(input)) return "login";
    for (const l of this.fields.logins) {
      // F3: a sign-up's username that is also an identity e-mail keeps one icon (its menu has both).
      if (l.password === input || l.username === input) return l.kind === "new" ? (this.idFields.has(input) ? "identity" : "new") : "login";
    }
    if (this.fields.otp.includes(input)) return "otp";
    // F4: a card field (never also a login or identity field: the core's heads exclude each other).
    if (this.ccFields.has(input)) return "card";
    return this.idFields.has(input) ? "identity" : null;
  }

  private focused(): HTMLInputElement | null {
    let a: Element | null = document.activeElement;
    while (a?.shadowRoot?.activeElement) a = a.shadowRoot.activeElement;
    return a instanceof HTMLInputElement ? a : null;
  }

  private eligible(t: HTMLInputElement): boolean {
    return this.touched.has(t) && iconFor(this.kindOf(t), this.offer);
  }

  private onFocus(e: FocusEvent): void {
    const t = e.composedPath()[0];
    if (!(t instanceof HTMLInputElement)) return;
    // A focus right after a trusted key or pointer press is the user's (Tab, click).
    if (recentActivity()) this.touched.add(t);
    if (this.idFields.has(t)) this.lastIdField = t;
    if (this.eligible(t)) this.ui.showIcon(t);
    else if (!this.ui.isOpen) this.ui.hideIcon();
  }

  private onBlur(): void {
    if (this.ui.isOpen) return;
    const f = this.focused();
    if (!f || !this.eligible(f)) this.ui.hideIcon();
  }

  private refreshIcon(): void {
    const f = this.focused();
    if (f && this.eligible(f)) this.ui.showIcon(f);
  }

  /** Re-reports on the worker's request (popup opened, worker restarted). */
  announce(): void {
    this.reported = "";
    void this.report();
  }

  private loginFor(field: HTMLInputElement | null): LoginFields | null {
    const current = this.fields.logins.filter((l) => l.kind === "current");
    if (field) {
      const hit = current.find((l) => l.password === field || l.username === field);
      if (hit) return hit;
    }
    return current[0] ?? null;
  }

  private usernameStepFor(field: HTMLInputElement | null): HTMLInputElement | null {
    if (field && this.fields.usernameSteps.includes(field)) return field;
    return this.fields.usernameSteps[0] ?? null;
  }

  private otpFor(field: HTMLInputElement | null): readonly HTMLInputElement[] {
    const one = field && this.fields.otp.includes(field) ? field : this.fields.otp[0];
    return one ? codeBoxes(one, this.fields) : [];
  }

  /** `fill.apply` from our worker. Returns the result code (also acked separately). */
  async apply(fill: FillApply): Promise<FillResult | "origin_changed" | "not_classified"> {
    // e2e marker (dev only): whether the last fill message carried a password (never its value).
    if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastFillHadPassword"] = String(fill.password !== null);
    if (fill.origin !== location.origin) return "origin_changed";
    // The field the fill is for, before any wait (review F1-9: the page can't steer it by moving focus).
    const anchor = this.ui.isOpen ? this.openedFor : this.focused();
    // Fresh detection: the page may have changed since the last scan; classified before the fill.
    const scan = buildScan(document);
    // F2: the fill's own item's corrections apply (the worker knows the item by `fillId`); without
    // that answer nothing is filled (it must not run on another item's corrections).
    if (!(await classes.refresh(scan, { fillId: fill.fillId }))) return "not_classified";
    // DC-8 again after the wait: the frame may have navigated meanwhile.
    if (fill.origin !== location.origin) return "origin_changed";
    this.fields = detectFromScan(scan);
    this.ui.close();
    this.openedFor = null;
    const login = this.loginFor(anchor);
    // No login with a password field: an identifier-only step gets the username alone.
    const usernameOnly = login ? null : this.usernameStepFor(anchor);
    const result = await applyFill({ login, otp: this.otpFor(anchor), usernameOnly }, fill, anchor);
    if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastFill"] = result;
    return result;
  }

  /** The content script's listener for worker messages. */
  onMessage(message: unknown): Promise<unknown> | undefined {
    const control = parseFillControl(message);
    if (control) {
      switch (control.type) {
        case "fill.announce":
          this.announce();
          break;
        case "fill.reclassify":
          this.reclassify();
          break;
        case "fill.pick":
          return Promise.resolve({ ok: true, result: { picking: this.pick.start() } });
        case "fill.pickEnd":
          this.pick.stop();
          break;
        case "fill.teachAnchor":
          return Promise.resolve({ ok: true, result: this.teachAnchor() });
        case "identity.where":
          return Promise.resolve({ ok: true, result: this.identity.where(this.ui.isOpen ? this.openedFor : null) });
        case "identity.open":
          return this.openIdentity().then((opened) => ({ ok: true, result: { opened } }));
        case "card.where":
          return Promise.resolve({ ok: true, result: this.card.where(this.ui.isOpen ? this.openedFor : this.popoutField) });
        case "card.open":
          return this.openCard().then((opened) => ({ ok: true, result: { opened } }));
        default:
          this.ui.closeFrame();
      }
      return Promise.resolve({ ok: true, result: null });
    }
    const ida = parseIdentityApply(message);
    if (ida) {
      return this.identity.apply(ida).then((o) => {
        if (o.result === "filled") this.ui.close();
        if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastIdentityFill"] = `${o.result}/${o.skipped}`;
        void ask({ type: "content.fillAck", fillId: ida.fillId, result: o.result });
        return o.result === "filled" ? { ok: true, result: { skipped: o.skipped } } : { ok: false, error: o.result };
      });
    }
    const cap = parseCardApply(message);
    if (cap) {
      return this.card.apply(cap).then((o) => {
        if (o.result === "filled") this.ui.close();
        if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastCardFill"] = `${o.result}/${o.skipped}`;
        void ask({ type: "content.fillAck", fillId: cap.fillId, result: o.result });
        return o.result === "filled" ? { ok: true, result: { skipped: o.skipped } } : { ok: false, error: o.result };
      });
    }
    const rec = parseRecipeControl(message);
    if (rec) {
      switch (rec.type) {
        case "recipe.probe": {
          const f = this.recipe.probe();
          if (f) void reportForm(rec.probeId, f);
          return Promise.resolve({ ok: true, result: null });
        }
        case "recipe.where":
          return Promise.resolve({ ok: true, result: this.recipe.where() });
        case "recipe.values":
          return this.recipe.values().then((v) => ({ ok: true, result: v }));
      }
    }
    const rap = parseRecipeApply(message);
    if (rap) {
      return this.recipe.apply(rap).then((o) => {
        if (o.result === "filled") this.ui.close();
        if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastRecipeFill"] = `${o.result}/${o.skipped}`;
        void ask({ type: "content.fillAck", fillId: rap.fillId, result: o.result });
        return o.result === "filled" ? { ok: true, result: { skipped: o.skipped } } : { ok: false, error: o.result };
      });
    }
    const one = parseIdentityApplyOne(message);
    if (one) {
      const result = this.identity.applyOne(one, this.openedFor);
      if (result === "filled") this.ui.close();
      if (__PVAULT_DEV__) document.documentElement.dataset["pvaultLastIdentityFill"] = `${result}/0`;
      void ask({ type: "content.fillAck", fillId: one.fillId, result });
      return Promise.resolve(result === "filled" ? { ok: true, result: { skipped: 0 } } : { ok: false, error: result });
    }
    const fill = parseFillApply(message);
    if (!fill) return undefined;
    return this.apply(fill).then((result) => {
      // The ack goes as its own message so the worker sees our documentId (DC-8).
      void ask({ type: "content.fillAck", fillId: fill.fillId, result });
      return result === "filled" ? { ok: true, result } : { ok: false, error: result };
    });
  }
}
