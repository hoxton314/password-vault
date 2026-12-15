// The service worker's rotation side (Phase 6; docs/PHASE6-UI-HANDOFF.md "Extension", PHASE6-IPC.md
// §3–§6, rotation-agent §2.4–§2.9; rules 1–8 of BRIEF-P6-EXT):
//
// - per tab, the rotation the vault offers for it (`rotation_current {url, top_url}`, metadata only),
//   asked on tab activation and navigation, on the daemon's `rotation_open` event and when the panel
//   or the popup asks; a tab with one gets the side panel enabled and the "↻" badge (lead decision Q1);
// - the side panel's requests (`rotation.*`): Open a plan step (navigation only, rule 2), "This is the
//   page" (`rotation_record_discovery`), "Remember this page" (`rotation_learn_url`), Generate (with
//   the change form's page hints), the presets (`rotation_set_generator_policy`), a typed password (Q8),
//   Fill and submit (M1: `rotation_fill_values`, one content-script task by documentId, then
//   `rotation_submitted` retried until ok, then a suggestion from the result page), the outcomes and
//   verify (`fill_values … which: "candidate"`), and standalone Up next (Q2 b);
// - paired: on `rotation_open`, `rotation_pending_open` and a new tab on its URL (lead decision).
//
// The new password crosses this worker only inside `rotation.fill` / `rotation.fillLogin` to one
// document; nothing here stores, logs, shows or copies it. Every vault call decides by the item's own
// URL rules for the frame URL the browser reported (rule 2); this file never works around a refusal.

import { CodeError, errorCode } from "../shared/port-rpc.js";
import { presetPolicy } from "../shared/rotation-presets.js";
import {
  type PanelView,
  type PendingOpen,
  type QueueEntry,
  type RotationCandidateView,
  type RotationCurrent,
  type RotationFillValues,
  type RotationFormReport,
  type RotationPageRequest,
  type RotationQueue,
  type Suggestion,
  isRotationFillResult,
  isSuggestion,
  stepUrl,
} from "../shared/rotation-types.js";
import { isObj } from "../shared/validate.js";
import type { FillValues } from "../shared/vault-types.js";
import { frameUrls, originOf } from "./fill-policy.js";

export interface RotationDeps {
  /** The mode-independent vault (index.ts `vault`): offscreen WASM or the paired daemon. */
  readonly vault: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  readonly sessionState: () => string;
  readonly paired: () => boolean;
  readonly activeTab: () => Promise<{ tabId: number; url: string | undefined } | undefined>;
  readonly tabUrl: (tabId: number) => Promise<string | undefined>;
  readonly navigate: (tabId: number, url: string) => Promise<void>;
  readonly createTab: (url: string) => Promise<number | undefined>;
  readonly sendToTab: (tabId: number, message: unknown) => Promise<void>;
  readonly sendToDocument: (tabId: number, documentId: string, message: unknown) => Promise<unknown>;
  readonly setTabPanel: (tabId: number, enabled: boolean) => Promise<void>;
  readonly setTabBadge: (tabId: number, text: string | null) => Promise<void>;
  readonly persistDeviceState: (deviceState: unknown) => Promise<void>;
  readonly now: () => number;
  readonly sleep: (ms: number) => Promise<void>;
}

/** A content caller (index.ts classifies it from the browser's sender). */
export interface RotationFrame {
  readonly tabId: number;
  readonly frameId: number;
  readonly documentId: string;
  readonly url: string;
  readonly topUrl: string | undefined;
}

interface FormEntry extends RotationFrame {
  readonly report: RotationFormReport;
}

/** What this worker remembers about one item's attempt (metadata only; dropped on lock). */
interface ItemNote {
  openedAt: number | null;
  foundStep: number | null;
  /** The tab URL "This is the page" was confirmed on: "Remember this page" stores only that one. */
  foundUrl: string | null;
  candidate: RotationCandidateView | null;
  suggestion: Suggestion | null;
  submitPending: boolean;
}

interface TabEntry {
  url: string | null;
  /** `rotation_current` for the tab's page. */
  current: RotationCurrent | null;
  /**
   * The last rotation shown in this tab: kept while the owner navigates to another page (an Open
   * step, a well-known redirect) so the card and its Open steps stay; everything that fills or saves
   * still needs `current` (the page itself must match).
   */
  sticky: RotationCurrent | null;
  /** Up next "Start" (standalone): the entry's host until the tab's page has the rotation. */
  waitingHost: string | null;
  badged: boolean;
}

export const ROTATION_BADGE = "↻";
/** How long the frames of a tab get to answer `rotation.probe`. */
const PROBE_WAIT_MS = 300;
/** After the submit, how long the result page gets before the suggestion is read. */
const RESULT_WAIT_MS = 2_500;
const UP_NEXT = 5;

const key = (v: string, i: string): string => `${v}/${i}`;

function isHttp(url: string | undefined | null): url is string {
  return typeof url === "string" && /^https?:\/\//i.test(url);
}

function hostOf(url: string | null): string | null {
  if (!isHttp(url)) return null;
  try {
    return new URL(url).host;
  } catch {
    return null;
  }
}

/** A queue entry's host as the Up next navigation target: a plain host name only. */
export function upNextUrl(host: string | null): string | null {
  if (host === null || !/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$/i.test(host) || host.length > 253) return null;
  return `https://${host}/`;
}

export class RotationService {
  private readonly tabs = new Map<number, TabEntry>();
  private readonly notes = new Map<string, ItemNote>();
  private readonly forms = new Map<number, FormEntry[]>();
  private queue: RotationQueue | null = null;
  /** Bumped by every lock: nothing read before a lock is delivered or kept after it. */
  private epoch = 0;

  constructor(private readonly d: RotationDeps) {}

  // -------------------------------------------------------------------------------------------------
  // Lifecycle and events

  onLock(): void {
    this.epoch++;
    for (const [tabId, t] of this.tabs) if (t.badged) void this.d.setTabBadge(tabId, null).catch(() => undefined);
    this.tabs.clear();
    this.notes.clear();
    this.forms.clear();
    this.queue = null;
  }

  onTabRemoved(tabId: number): void {
    this.tabs.delete(tabId);
    this.forms.delete(tabId);
  }

  /** A tab navigated: its frames' reports are stale; ask for its rotation again once it loaded. */
  onTabUpdated(tabId: number, url: string | undefined, complete: boolean): void {
    if (url !== undefined) this.forms.delete(tabId);
    if (complete || url !== undefined) void this.refresh(tabId).catch(() => undefined);
  }

  onTabActivated(tabId: number): void {
    void this.refresh(tabId).catch(() => undefined);
  }

  /**
   * Paired `rotation_open` (PHASE6-IPC §3; lead decision): the desktop's recorded open target, consumed
   * with `rotation_pending_open`, opens in a new tab (navigation only); `rotation_current` for that tab
   * then finds the item. The active tab is asked again too.
   */
  async onRotationOpen(): Promise<void> {
    if (this.d.sessionState() !== "unlocked" || !this.d.paired()) return;
    const epoch = this.epoch;
    let p: PendingOpen | null = null;
    try {
      p = (await this.d.vault("rotationPendingOpen", {})) as PendingOpen | null;
    } catch {
      p = null;
    }
    if (epoch !== this.epoch) return;
    if (p) {
      const tabId = await this.d.createTab(p.url);
      if (tabId !== undefined) {
        const t = this.tab(tabId);
        t.waitingHost = hostOf(p.url);
        await this.d.setTabPanel(tabId, true).catch(() => undefined);
      }
      return;
    }
    const a = await this.d.activeTab();
    if (a) await this.refresh(a.tabId);
  }

  /** `content.rotationForm`: a frame of the tab has a change (or login) form. */
  onFormReport(c: RotationFrame, r: RotationFormReport): { accepted: boolean } {
    if (this.d.sessionState() !== "unlocked") return { accepted: false };
    const list = (this.forms.get(c.tabId) ?? []).filter((e) => e.documentId !== c.documentId && e.frameId !== c.frameId);
    list.push({ ...c, report: r });
    this.forms.set(c.tabId, list);
    return { accepted: true };
  }

  private tab(tabId: number): TabEntry {
    let t = this.tabs.get(tabId);
    if (!t) {
      t = { url: null, current: null, sticky: null, waitingHost: null, badged: false };
      this.tabs.set(tabId, t);
    }
    return t;
  }

  private note(v: string, i: string): ItemNote {
    let n = this.notes.get(key(v, i));
    if (!n) {
      n = { openedAt: null, foundStep: null, foundUrl: null, candidate: null, suggestion: null, submitPending: false };
      this.notes.set(key(v, i), n);
    }
    return n;
  }

  /** Asks the vault for the tab's rotation; enables the panel and badges the tab when there is one. */
  async refresh(tabId: number, knownUrl?: string): Promise<TabEntry> {
    const t = this.tab(tabId);
    const url = knownUrl ?? (await this.d.tabUrl(tabId)) ?? null;
    t.url = url;
    if (this.d.sessionState() !== "unlocked" || !isHttp(url)) {
      t.current = null;
    } else {
      const epoch = this.epoch;
      let cur: RotationCurrent | null = null;
      try {
        cur = (await this.d.vault("rotationCurrent", { url, topUrl: null })) as RotationCurrent | null;
      } catch {
        cur = null;
      }
      if (epoch !== this.epoch) return t;
      t.current = cur;
      if (cur) {
        // A rotation from another item replaces the sticky one; the same item refreshes it.
        t.sticky = cur;
        t.waitingHost = null;
      }
    }
    const show = t.current !== null || t.sticky !== null;
    if (show !== t.badged) {
      t.badged = show;
      await this.d.setTabBadge(tabId, show ? ROTATION_BADGE : null).catch(() => undefined);
      if (show) await this.d.setTabPanel(tabId, true).catch(() => undefined);
    }
    return t;
  }

  // -------------------------------------------------------------------------------------------------
  // Panel requests

  async handlePage(req: RotationPageRequest): Promise<unknown> {
    switch (req.type) {
      case "rotation.panel":
        return this.panelView();
      case "rotation.queue":
        return this.upNext(req.dayStartMs);
      case "rotation.startFromQueue":
        return this.startFromQueue(req.vaultId, req.itemId);
      case "rotation.openStep":
        return this.openStep(req.vaultId, req.itemId, req.step);
      case "rotation.found":
        return this.found(req.vaultId, req.itemId, req.step, req.url);
      case "rotation.learnUrl":
        return this.learnUrl(req.vaultId, req.itemId);
      case "rotation.generate":
        return this.generate(req.vaultId, req.itemId);
      case "rotation.preset": {
        const { tabId, cur } = await this.onPage(req.vaultId, req.itemId);
        await this.write("rotationSetGeneratorPolicy", { vaultId: cur.vault_id, itemId: cur.item_id, policy: presetPolicy(req.preset) });
        return this.generateFor(tabId, cur);
      }
      case "rotation.saveTyped":
        try {
          return await this.saveTyped(req.vaultId, req.itemId, req.password);
        } finally {
          req.password.fill(0);
        }
      case "rotation.fillSubmit":
        return this.fillSubmit(req.vaultId, req.itemId);
      case "rotation.outcome":
        return this.outcome(req);
      case "rotation.verifyFill":
        return this.verifyFill(req.vaultId, req.itemId);
    }
  }

  async panelView(): Promise<PanelView> {
    const state = this.d.sessionState();
    const mode = this.d.paired() ? "paired" : "standalone";
    const a = await this.d.activeTab();
    if (!a) return this.view(state, mode, null, null);
    const t = await this.refresh(a.tabId, a.url);
    return this.view(state, mode, t, hostOf(t.url));
  }

  private view(state: string, mode: "standalone" | "paired", t: TabEntry | null, tabHost: string | null): PanelView {
    const pageUrl = isHttp(t?.url) ? t!.url : null;
    const card = t?.current ?? t?.sticky ?? null;
    const n = card ? this.notes.get(key(card.vault_id, card.item_id)) : undefined;
    return {
      state,
      mode,
      tabHost,
      pageUrl,
      current: card,
      onPage: t?.current !== null && t?.current !== undefined,
      foundStep: n?.foundStep ?? null,
      candidate: n?.candidate ?? null,
      suggestion: n?.suggestion ?? null,
      submitPending: n?.submitPending ?? false,
      waitingHost: t?.current ? null : (t?.waitingHost ?? null),
    };
  }

  /** The tab's rotation must be this item and the page must match it (fills and saves). */
  private async onPage(vaultId: string, itemId: string): Promise<{ tabId: number; url: string; cur: RotationCurrent }> {
    const a = await this.d.activeTab();
    if (!a) throw new CodeError("no_tab_url");
    const t = await this.refresh(a.tabId, a.url);
    const cur = t.current;
    if (!cur || cur.vault_id !== vaultId || cur.item_id !== itemId || !isHttp(t.url)) throw new CodeError("not_on_page");
    return { tabId: a.tabId, url: t.url, cur };
  }

  /** The card shown in the active tab (sticky allowed: Open steps work from any page). */
  private async card(vaultId: string, itemId: string): Promise<{ tabId: number; cur: RotationCurrent; t: TabEntry }> {
    const a = await this.d.activeTab();
    if (!a) throw new CodeError("no_tab_url");
    const t = await this.refresh(a.tabId, a.url);
    const cur = t.current ?? t.sticky;
    if (!cur || cur.vault_id !== vaultId || cur.item_id !== itemId) throw new CodeError("not_in_rotation");
    return { tabId: a.tabId, cur, t };
  }

  /** A vault write; a returned device state (standalone) is persisted. */
  private async write(method: string, params: unknown, timeoutMs?: number): Promise<unknown> {
    const r = await this.d.vault(method, params, timeoutMs);
    if (isObj(r) && Object.hasOwn(r, "deviceState")) {
      if (r["deviceState"] !== null) await this.d.persistDeviceState(r["deviceState"]);
      return r["result"];
    }
    return r;
  }

  private async upNext(dayStartMs: number): Promise<unknown> {
    const q = (await this.d.vault("rotationQueue", { dayStartMs })) as RotationQueue;
    this.queue = q;
    const a = await this.d.activeTab();
    const t = a ? this.tabs.get(a.tabId) : undefined;
    const shown = t?.current ?? t?.sticky ?? null;
    const entries = q.ready.filter((e) => !(shown && e.vault_id === shown.vault_id && e.item_id === shown.item_id)).slice(0, UP_NEXT);
    return {
      entries: entries.map((e) => ({ vault_id: e.vault_id, item_id: e.item_id, title: e.title, host: e.host, why: e.why[0]?.label ?? null })),
      progress: q.progress,
    };
  }

  /**
   * Up next "Start" (lead decision, Q2 b): `rotation_start`, then the active tab goes to the entry's
   * own host (`https://<host>/`, from the queue the worker read, not from the panel). The plan's Open
   * steps take over once `rotation_current` finds the item there.
   */
  private async startFromQueue(vaultId: string, itemId: string): Promise<unknown> {
    const e: QueueEntry | undefined = this.queue?.ready.find((x) => x.vault_id === vaultId && x.item_id === itemId);
    if (!e) throw new CodeError("not_in_queue");
    const target = upNextUrl(e.host);
    const a = await this.d.activeTab();
    if (!a) throw new CodeError("no_tab_url");
    if (e.state === "pending") await this.write("rotationStart", { vaultId, itemId });
    this.note(vaultId, itemId).openedAt = this.d.now();
    const t = this.tab(a.tabId);
    t.sticky = null;
    t.waitingHost = e.host;
    if (target) await this.d.navigate(a.tabId, target);
    return { navigated: target !== null, host: e.host };
  }

  private async openStep(vaultId: string, itemId: string, step: number): Promise<unknown> {
    const { tabId, cur } = await this.card(vaultId, itemId);
    const s = cur.plan.steps[step];
    if (!s) throw new CodeError("bad_request");
    const url = stepUrl(s);
    // Navigation only (rule 2): the URL never authorises a fill. https only, as the plan gives it.
    if (url === null || !/^https:\/\//i.test(url)) throw new CodeError("no_step_url");
    const n = this.note(vaultId, itemId);
    n.openedAt ??= this.d.now();
    await this.d.navigate(tabId, url);
    return { opened: true };
  }

  /**
   * "This is the page": only for the page the panel offered it on (`offered`, the view's `pageUrl`);
   * a tab that has moved on since (a redirect, a click in the page) is refused, so the discovery and a
   * later "Remember this page" never record a page the owner didn't look at.
   */
  private async found(vaultId: string, itemId: string, step: number, offered: string): Promise<unknown> {
    const { cur, t } = await this.card(vaultId, itemId);
    const s = cur.plan.steps[step];
    if (!s) throw new CodeError("bad_request");
    if (t.url !== offered) throw new CodeError("page_changed");
    const n = this.note(vaultId, itemId);
    const locatingMs = n.openedAt === null ? null : Math.max(0, Math.round(this.d.now() - n.openedAt));
    await this.write("rotationRecordDiscovery", { vaultId, itemId, foundBy: s.kind, locatingMs });
    n.foundStep = step;
    n.foundUrl = offered;
    return { found_by: s.kind };
  }

  private async learnUrl(vaultId: string, itemId: string): Promise<unknown> {
    const { t } = await this.card(vaultId, itemId);
    const url = t.url;
    if (!url || !/^https:\/\//i.test(url)) throw new CodeError("bad_change_url");
    // "Remember this page" is offered for the page "This is the page" confirmed: not another one the
    // tab reached since.
    if (url !== this.notes.get(key(vaultId, itemId))?.foundUrl) throw new CodeError("page_changed");
    // The tab's URL as the browser reports it (never from the panel or the page).
    return this.write("rotationLearnUrl", { vaultId, itemId, url });
  }

  /** Starts the attempt when the item is still pending (the extension starts it, PHASE6-IPC §1). */
  private async ensureStarted(cur: RotationCurrent): Promise<void> {
    if (cur.state === "pending") await this.write("rotationStart", { vaultId: cur.vault_id, itemId: cur.item_id });
  }

  /** Asks the tab's frames for their change / login forms. */
  private async probe(tabId: number): Promise<FormEntry[]> {
    this.forms.delete(tabId);
    await this.d.sendToTab(tabId, { type: "rotation.probe" }).catch(() => undefined);
    await this.d.sleep(PROBE_WAIT_MS);
    return this.forms.get(tabId) ?? [];
  }

  /** The change form's frame: the top frame's if it has one, else the first frame that reported one. */
  private async changeForm(tabId: number, tabUrl: string): Promise<FormEntry | null> {
    const forms = (await this.probe(tabId)).filter((f) => f.report.fields > 0 && (f.frameId === 0 || f.topUrl === tabUrl));
    return forms.find((f) => f.frameId === 0) ?? forms[0] ?? null;
  }

  private async generate(vaultId: string, itemId: string): Promise<unknown> {
    const { tabId, cur } = await this.onPage(vaultId, itemId);
    return this.generateFor(tabId, cur);
  }

  private async generateFor(tabId: number, cur: RotationCurrent): Promise<unknown> {
    const t = this.tab(tabId);
    const tabUrl = t.url!;
    await this.ensureStarted(cur);
    const f = await this.changeForm(tabId, tabUrl);
    const u = f ? frameUrls(f.frameId, f.url, f.topUrl) : { url: tabUrl, topUrl: null };
    if (!u) throw new CodeError("no_top_url");
    // Page hints from the detected new-password field (§2.5); `pattern` is never read.
    const hints = f && (f.report.passwordrules !== null || f.report.minLength !== null || f.report.maxLength !== null)
      ? { passwordrules: f.report.passwordrules, min_length: f.report.minLength, max_length: f.report.maxLength }
      : null;
    const r = (await this.write("rotationGenerate", { vaultId: cur.vault_id, itemId: cur.item_id, url: u.url, topUrl: u.topUrl, pageHints: hints }, 60_000)) as RotationCandidateView;
    const n = this.note(cur.vault_id, cur.item_id);
    n.candidate = r;
    n.suggestion = null;
    await this.refresh(tabId);
    return r;
  }

  private async saveTyped(vaultId: string, itemId: string, password: number[]): Promise<unknown> {
    const { tabId, url, cur } = await this.onPage(vaultId, itemId);
    await this.ensureStarted(cur);
    const f = await this.changeForm(tabId, url);
    const u = f ? frameUrls(f.frameId, f.url, f.topUrl) : { url, topUrl: null };
    if (!u) throw new CodeError("no_top_url");
    const r = (await this.write("rotationSaveTyped", { vaultId, itemId, url: u.url, topUrl: u.topUrl, password }, 160_000)) as RotationCandidateView;
    const n = this.note(vaultId, itemId);
    n.candidate = r;
    n.suggestion = null;
    await this.refresh(tabId);
    return r;
  }

  /**
   * "Fill and submit" (M1): one click, one content-script task in one document (DC-8), then
   * `rotation_submitted` retried until ok, then a suggestion from the result page.
   */
  private async fillSubmit(vaultId: string, itemId: string): Promise<unknown> {
    const epoch = this.epoch;
    const { tabId, url, cur } = await this.onPage(vaultId, itemId);
    if (!cur.has_candidate) throw new CodeError("no_candidate");
    const f = await this.changeForm(tabId, url);
    if (!f) throw new CodeError("no_change_form");
    const u = frameUrls(f.frameId, f.url, f.topUrl);
    const origin = originOf(f.url);
    if (!u || origin === null) throw new CodeError("no_top_url");
    // The vault decides by the item's own rules for this frame's URL (M2, D49; never a sibling).
    const v = (await this.d.vault("rotationFillValues", { vaultId, itemId, url: u.url, topUrl: u.topUrl }, 160_000)) as RotationFillValues;
    if (epoch !== this.epoch || this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    let result: string;
    try {
      const r = await this.d.sendToDocument(tabId, f.documentId, { type: "rotation.fill", origin, current: v.current, candidate: v.candidate });
      result = isObj(r) && r["ok"] === true && isRotationFillResult(r["result"]) ? r["result"] : "unknown";
    } catch {
      // The document went away while the task ran: the submit may have happened.
      result = "unknown";
    }
    if (result === "type_changed" || result === "type_changed_submit") {
      // M5 (P6E-5, lead decision 3): the page may have read the candidate, so it is set aside
      // (`abandon`, reason `type_changed`: it goes to history as unused, rule 4) and the attempt starts
      // again, so the next Generate makes a fresh one. Nothing is recorded as submitted.
      await this.retire(vaultId, itemId, tabId, epoch);
      throw new CodeError(result);
    }
    if (result !== "submitted" && result !== "unknown") throw new CodeError(result);
    const n = this.note(vaultId, itemId);
    n.suggestion = null;
    void this.submitted(vaultId, itemId, epoch);
    n.suggestion = await this.suggestion(tabId, f, epoch);
    return { result, suggestion: n.suggestion };
  }

  /** The candidate set aside after a type change (M5): abandon, then a new attempt (no candidate). */
  private async retire(vaultId: string, itemId: string, tabId: number, epoch: number): Promise<void> {
    if (epoch !== this.epoch) throw new CodeError("locked");
    await this.write("rotationOutcome", { vaultId, itemId, outcome: "abandon", snooze: null, reason: "type_changed", works: null }, 160_000);
    const n = this.note(vaultId, itemId);
    n.candidate = null;
    n.suggestion = null;
    if (epoch !== this.epoch) throw new CodeError("locked");
    await this.write("rotationStart", { vaultId, itemId });
    await this.refresh(tabId);
  }

  /** `rotation_submitted`, retried until the vault acknowledges it (rule 8), stopped by a lock. */
  private async submitted(vaultId: string, itemId: string, epoch: number): Promise<void> {
    const n = this.note(vaultId, itemId);
    n.submitPending = true;
    let wait = 1_000;
    while (epoch === this.epoch) {
      try {
        await this.write("rotationSubmitted", { vaultId, itemId });
        n.submitPending = false;
        return;
      } catch (e) {
        // `locked`: the next unlock shows the item as unconfirmed (§4); nothing more to do here.
        if (errorCode(e) === "locked") return;
        await this.d.sleep(wait);
        wait = Math.min(wait * 2, 30_000);
      }
    }
  }

  /** What the result page suggests (§2.6 step 4): navigation away, an error near the field, success text. */
  private async suggestion(tabId: number, f: FormEntry, epoch: number): Promise<Suggestion> {
    await this.d.sleep(RESULT_WAIT_MS);
    if (epoch !== this.epoch) return "unclear";
    const now = await this.d.tabUrl(tabId);
    if (now !== undefined && f.frameId === 0 && now !== f.url) return "navigated";
    try {
      const r = await this.d.sendToDocument(tabId, f.documentId, { type: "rotation.observe" });
      return isObj(r) && r["ok"] === true && isSuggestion(r["result"]) ? r["result"] : "unclear";
    } catch {
      // The document is gone: the page navigated away.
      return "navigated";
    }
  }

  private async outcome(req: Extract<RotationPageRequest, { type: "rotation.outcome" }>): Promise<unknown> {
    const { tabId, t } = await this.card(req.vaultId, req.itemId);
    await this.write("rotationOutcome", { vaultId: req.vaultId, itemId: req.itemId, outcome: req.outcome, snooze: req.snooze, reason: req.reason, works: req.works }, 160_000);
    const n = this.note(req.vaultId, req.itemId);
    if (req.outcome === "rejected") {
      // Back to Generate (§2.6 step 7): the rejected candidate is in history.
      n.candidate = null;
      n.suggestion = null;
    } else {
      this.notes.delete(key(req.vaultId, req.itemId));
      if (t.sticky?.vault_id === req.vaultId && t.sticky.item_id === req.itemId) t.sticky = null;
    }
    await this.refresh(tabId);
    return { done: true };
  }

  /** Verify (§2.6 step 5): sub-step `verifying`, then the candidate into the page's login form. */
  private async verifyFill(vaultId: string, itemId: string): Promise<unknown> {
    const epoch = this.epoch;
    const { tabId, url, cur } = await this.onPage(vaultId, itemId);
    if (cur.sub_step !== "verifying") await this.write("rotationSetSubStep", { vaultId, itemId, subStep: "verifying" });
    const forms = (await this.probe(tabId)).filter((f) => f.report.login && (f.frameId === 0 || f.topUrl === url));
    const f = forms.find((x) => x.frameId === 0) ?? forms[0];
    if (!f) throw new CodeError("no_login_form");
    const u = frameUrls(f.frameId, f.url, f.topUrl);
    const origin = originOf(f.url);
    if (!u || origin === null) throw new CodeError("no_top_url");
    // Ordinary autofill's path with `which: "candidate"` (PHASE6-IPC §3; the ordinary sibling rule).
    const v = (await this.d.vault("fillValues", { vaultId, itemId, url: u.url, topUrl: u.topUrl, allowSibling: false, which: "candidate" }, 160_000)) as FillValues;
    if (epoch !== this.epoch || this.d.sessionState() !== "unlocked") throw new CodeError("locked");
    const r = await this.d.sendToDocument(tabId, f.documentId, { type: "rotation.fillLogin", origin, username: v.username, password: v.password });
    const result = isObj(r) && r["ok"] === true && isRotationFillResult(r["result"]) ? r["result"] : "frame_gone";
    if (result !== "filled") throw new CodeError(result);
    await this.refresh(tabId);
    return { filled: true };
  }
}
