// D72 Paste in the service worker (paste.md §4, §5, §8.5, §8.6): the popup's `paste.*` requests in both
// modes, the page context menus, the opt-in notifications and the per-device settings (§9).
//
// - **Standalone:** everything runs in the offscreen document (offscreen/paste-host.ts, the WASM core);
//   this module only forwards and builds the draft from the composer's choices.
// - **Paired (D65, §8.5):** the desktop app does everything; requests map onto its `paste_*`
//   native-messaging kinds (crates/pvault-daemon/src/nm/pastes.rs). Files are sent and saved through
//   the desktop app, and it does the notifications and auto-copy itself (§5.3), so the extension raises
//   none. Copies use the extension's copy path with the one value the desktop app returned.
//
// Pure apart from the injected calls, so the unit tests run it against fakes.

import { CodeError } from "../shared/port-rpc.js";
import type { PageRequest } from "../shared/messages.js";
import {
  type Composer,
  type PasteSettings,
  draftJson,
  newComposer,
  parseSettings,
} from "../shared/paste.js";
import { isB64Url, isBool, isObj, isStr } from "../shared/validate.js";
import type { PairedRequest } from "./native-session.js";

export type PasteMode = "standalone" | "paired";

export interface PasteServiceDeps {
  readonly mode: () => PasteMode;
  readonly unlocked: () => boolean;
  /** A call to the offscreen document (created when needed). */
  readonly offscreen: (method: string, params: unknown, timeoutMs?: number) => Promise<unknown>;
  /** The offscreen document's paste settings, if one is alive (no document is created for it). */
  readonly pushSettings: (s: PasteSettings) => Promise<void>;
  /** A paired request to the desktop app. */
  readonly paired: (type: PairedRequest, fields: Record<string, unknown>, timeoutMs?: number) => Promise<unknown>;
  readonly settingsStore: { get(): Promise<unknown>; set(v: PasteSettings): Promise<void> };
  readonly notifications: {
    show(id: string, title: string, message: string, buttons: readonly string[]): Promise<void>;
    clear(id: string): Promise<void>;
    ids(): Promise<string[]>;
  };
  /** Opens the popup on its Paste tab (a notification's Open, a context menu while locked). */
  readonly openPopup: () => Promise<void>;
  readonly setTabBadge: (tabId: number, text: string | null) => Promise<void>;
  /** The tab's own badge (null = it shows the global one), to restore after the send mark. */
  readonly tabBadge: (tabId: number) => Promise<string | null>;
  readonly setTimer: (fn: () => void, ms: number) => unknown;
}

/** Page context-menu items (§4). */
export const MENU = {
  selection: "pvault-paste-selection",
  link: "pvault-paste-link",
  page: "pvault-paste-page",
} as const;

export const MENU_TITLES: Readonly<Record<keyof typeof MENU, string>> = {
  selection: "Send selection to my devices",
  link: "Send link to my devices",
  page: "Send this page to my devices",
};

/** Notification ids: `pvault-paste:<c|o>:<paste id>` (`c` = it has a Copy button). */
const NOTICE_PREFIX = "pvault-paste:";

/** Every request waits at most this long for the offscreen document or the desktop app. */
const SEND_MS = 15 * 60_000;
const CALL_MS = 120_000;

function noticeId(pasteId: string, copy: boolean): string {
  return `${NOTICE_PREFIX}${copy ? "c" : "o"}:${pasteId}`;
}

/** `{pasteId, copy}` of one of our notification ids, or null. */
export function parseNoticeId(id: string): { readonly pasteId: string; readonly copy: boolean } | null {
  if (!id.startsWith(NOTICE_PREFIX)) return null;
  const [kind, pasteId] = id.slice(NOTICE_PREFIX.length).split(":");
  if ((kind !== "c" && kind !== "o") || !isB64Url(pasteId, 64)) return null;
  return { pasteId, copy: kind === "c" };
}

/** The paired `paste_send` fields for a text draft (§8.5): `lifetime` only when the user chose it. */
export function pairedSendFields(c: Composer, text: string | null, pageUrl: string | null): Record<string, unknown> {
  const f: Record<string, unknown> = { secret: c.secret, once: c.once };
  if (c.target !== null) f["target"] = c.target;
  if (text !== null && text !== "") f["text"] = text;
  if (pageUrl !== null) f["page_url"] = pageUrl;
  if (c.lifetimeChosen) f["lifetime"] = c.lifetime;
  const title = c.title.trim();
  if (title !== "") f["title"] = title;
  return f;
}

export class PasteService {
  private settingsCache: PasteSettings | null = null;

  constructor(private readonly d: PasteServiceDeps) {}

  /** The per-device settings (§9; storage.local, malformed = defaults). */
  async settings(): Promise<PasteSettings> {
    this.settingsCache ??= parseSettings(await this.d.settingsStore.get());
    return this.settingsCache;
  }

  private need(): PasteMode {
    if (!this.d.unlocked()) throw new CodeError("locked");
    return this.d.mode();
  }

  private standalone(): void {
    if (this.need() !== "standalone") throw new CodeError("not_available_paired");
  }

  /** Sends a text (or a page) with the composer's choices; `{paste, auto_secret}`. */
  async sendText(c: Composer, text: string, source: "typed" | "page", pageUrl: string | null): Promise<unknown> {
    if (this.need() === "paired") {
      const r = await this.d.paired("paste_send", pairedSendFields(c, text, pageUrl), SEND_MS);
      // The desktop app's `paste_send` has no pin; the composer's pin follows as `paste_pin`.
      if (c.pinned && isObj(r) && isObj(r["paste"]) && isB64Url(r["paste"]["paste_id"], 64)) {
        const pinned = await this.d.paired("paste_pin", { paste_id: r["paste"]["paste_id"], pinned: true }, CALL_MS).catch(() => null);
        if (isObj(pinned)) return { ...r, paste: pinned };
      }
      return r;
    }
    const draft = draftJson(c, { file: null, source, pageUrl, maxFileBytes: null });
    return this.d.offscreen("paste.send", { draft, text, fileUrl: null }, SEND_MS);
  }

  /** The popup's `paste.*` requests. */
  async handlePage(req: PageRequest): Promise<unknown> {
    switch (req.type) {
      case "paste.list": {
        if (this.need() === "paired") {
          const r = await this.d.paired("paste_list", {}, CALL_MS);
          if (!isObj(r)) throw new CodeError("bad_daemon_output");
          return { ...r, mode: "paired" };
        }
        return this.d.offscreen("paste.list", { refresh: req.refresh }, CALL_MS);
      }
      case "paste.send": {
        if (req.fileUrl !== null) {
          // §8.5: a paired extension sends files through the desktop app.
          this.standalone();
          const draft = draftJson(req.composer, {
            file: { name: req.fileName ?? "", mime: req.fileMime ?? "" },
            source: "typed",
            pageUrl: null,
            maxFileBytes: null,
          });
          return this.d.offscreen("paste.send", { draft, text: null, fileUrl: req.fileUrl }, SEND_MS);
        }
        return this.sendText(req.composer, req.text ?? "", "typed", null);
      }
      case "paste.copy":
        return this.copy(req.pasteId, req.take);
      case "paste.text": {
        if (this.need() === "paired") {
          const r = await this.d.paired("paste_get", { paste_id: req.pasteId, reveal: req.reveal }, CALL_MS);
          if (!isObj(r) || !isStr(r["text"], 2_000_000) || !isBool(r["secret"])) throw new CodeError("bad_daemon_output");
          return { text: r["text"], secret: r["secret"] };
        }
        return this.d.offscreen("paste.text", { pasteId: req.pasteId, reveal: req.reveal }, CALL_MS);
      }
      case "paste.take":
        return this.need() === "paired"
          ? this.d.paired("paste_take", { paste_id: req.pasteId }, CALL_MS)
          : this.d.offscreen("paste.take", { pasteId: req.pasteId }, CALL_MS);
      case "paste.pin":
        return this.need() === "paired"
          ? this.d.paired("paste_pin", { paste_id: req.pasteId, pinned: req.pinned }, CALL_MS)
          : this.d.offscreen("paste.pin", { pasteId: req.pasteId, pinned: req.pinned }, CALL_MS);
      case "paste.expiry":
        return this.need() === "paired"
          ? this.d.paired("paste_expiry", { paste_id: req.pasteId, lifetime: req.lifetime }, CALL_MS)
          : this.d.offscreen("paste.expiry", { pasteId: req.pasteId, lifetime: req.lifetime }, CALL_MS);
      case "paste.delete":
        if (this.need() === "paired") await this.d.paired("paste_delete", { paste_id: req.pasteId }, CALL_MS);
        else await this.d.offscreen("paste.delete", { pasteId: req.pasteId }, CALL_MS);
        return null;
      case "paste.preview":
        this.standalone();
        return this.d.offscreen("paste.preview", { pasteId: req.pasteId, reveal: req.reveal }, CALL_MS);
      case "paste.save":
        this.standalone();
        return this.d.offscreen("paste.save", { pasteId: req.pasteId }, SEND_MS);
      case "paste.revoke":
        this.standalone();
        return this.d.offscreen("paste.revoke", { url: req.url }, 5_000);
      case "paste.reset":
        this.standalone();
        return this.d.offscreen("paste.reset", {}, CALL_MS);
      case "paste.devices":
        // api.md §18.5a: targets and sender names; paired from the desktop app.
        return this.need() === "paired" ? this.d.paired("paste_devices", {}, CALL_MS) : this.d.offscreen("paste.devices", {}, CALL_MS);
      case "paste.settings":
        return { settings: await this.settings(), mode: this.d.mode() };
      case "paste.setSettings": {
        const s = parseSettings(req.settings);
        await this.d.settingsStore.set(s);
        this.settingsCache = s;
        await this.d.pushSettings(s).catch(() => undefined);
        return { settings: s };
      }
      default:
        throw new CodeError("bad_request");
    }
  }

  /** Copy (§5.1, §5.2): a waiting one-time paste is taken first. */
  async copy(pasteId: string, take: boolean): Promise<unknown> {
    if (this.need() === "paired") {
      if (take) await this.d.paired("paste_take", { paste_id: pasteId }, CALL_MS);
      const r = await this.d.paired("paste_get", { paste_id: pasteId, reveal: true }, CALL_MS);
      if (!isObj(r) || !isStr(r["text"], 2_000_000, 1) || !isBool(r["secret"])) throw new CodeError("bad_daemon_output");
      return this.d.offscreen("copyPaste", { text: r["text"], secret: r["secret"] }, 5_000);
    }
    return this.d.offscreen("paste.copy", { pasteId }, CALL_MS);
  }

  // -------------------------------------------------------------------------------------------------
  // Context menus (§4): "Send selection / link / this page to my devices"; no image fetching.

  async onMenu(c: { readonly menuItemId: string; readonly selectionText: string | undefined; readonly linkUrl: string | undefined; readonly pageUrl: string | undefined; readonly tabId: number | undefined }): Promise<void> {
    const which = (Object.keys(MENU) as Array<keyof typeof MENU>).find((k) => MENU[k] === c.menuItemId);
    if (!which) return;
    if (!this.d.unlocked()) {
      await this.d.openPopup();
      return;
    }
    const composer = newComposer(await this.settings());
    let ok = false;
    try {
      if (which === "selection" && c.selectionText && c.selectionText.trim() !== "") {
        await this.sendText(composer, c.selectionText, "typed", null);
        ok = true;
      } else if (which === "link" && c.linkUrl) {
        await this.sendText(composer, c.linkUrl, "typed", null);
        ok = true;
      } else if (which === "page" && c.pageUrl && /^https?:\/\//i.test(c.pageUrl)) {
        await this.sendText(composer, "", "page", c.pageUrl);
        ok = true;
      }
    } catch {
      ok = false;
    }
    // No content anywhere: a mark on the tab's badge for a few seconds.
    if (c.tabId !== undefined) {
      const tabId = c.tabId;
      // The tab's own badge (a pending save's, P4A-3) comes back afterwards.
      const before = await this.d.tabBadge(tabId).catch(() => null);
      await this.d.setTabBadge(tabId, ok ? "✓" : "!").catch(() => undefined);
      this.d.setTimer(() => void this.d.setTabBadge(tabId, before).catch(() => undefined), 3_000);
    }
  }

  // -------------------------------------------------------------------------------------------------
  // Notifications (§5.2; standalone only: paired, the desktop app raises them)

  async notify(n: { readonly pasteId: string; readonly message: string; readonly canCopy: boolean }): Promise<void> {
    if (this.d.mode() !== "standalone" || !this.d.unlocked()) return;
    if (!(await this.settings()).notifications) return;
    await this.d.notifications.show(noticeId(n.pasteId, n.canCopy), "Password Vault", n.message, n.canCopy ? ["Copy", "Open"] : ["Open"]);
  }

  async onNotificationButton(id: string, index: number): Promise<void> {
    const n = parseNoticeId(id);
    if (!n) return;
    await this.d.notifications.clear(id).catch(() => undefined);
    if (n.copy && index === 0) {
      // §14: a notification's Copy of a Secret or one-time paste needs a factor typed this lock
      // period; the standalone extension is only ever unlocked by typing the master password.
      if (this.d.unlocked()) await this.copy(n.pasteId, false).catch(() => undefined);
      return;
    }
    await this.d.openPopup();
  }

  async onNotificationClicked(id: string): Promise<void> {
    if (!parseNoticeId(id)) return;
    await this.d.notifications.clear(id).catch(() => undefined);
    await this.d.openPopup();
  }

  /** Lock: the notifications go (they carry no content, but their Copy can no longer work). */
  async onLock(): Promise<void> {
    for (const id of await this.d.notifications.ids().catch(() => [] as string[])) {
      if (parseNoticeId(id)) await this.d.notifications.clear(id).catch(() => undefined);
    }
  }
}
