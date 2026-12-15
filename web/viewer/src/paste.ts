// The viewer's Paste page (D72, docs/spec/paste.md §8.7): composer, list, downloads, pin, lifetime,
// delete and the vault match on send, next to the item list. D72 P6: the viewer writes pastes and
// the paste-root grant only (api.md §18.1), never items.
//
// - **Delivery (§3):** one WebSocket while signed in (`PasteSocket`), reconnected after each token
//   refresh; a `paste` nudge with a higher `seq` lists again; a `vault` nudge asks the page to sync.
//   While no socket is live the page polls `GET /v1/pastes` every 15 s. The first list after sign-in
//   shows what came meanwhile, never as notifications and never auto-copied.
// - **RAM only (data-model §7, §18.5):** summaries, revealed text and downloaded bytes live in this
//   object and the WASM session; nothing goes to any storage, no service worker. `stop()` drops all
//   of it (lock, sign-out, leaving the page). A file reaches disk only through "Save as" (a `blob:`
//   download revoked right after, §8.7).
// - **Secret (§6, §15):** masked everywhere, its title and file name too, until Reveal; a reveal
//   lasts 30 s or until the page changes view; copies are cleared after 30 s (the page's clipboard rule).
// - **Rendering (§10):** text as text (textContent only), collapsed after 20 lines; an `http(s)` link
//   gets an "Open" link the user clicks; nothing is fetched or opened by itself.
// - Every action checks the idle and 12 h limits first (`host.alive()`), like the item actions.

import type { WebSession } from "pvault-wasm-glue";
import { codeOf, errorText } from "./logic.js";
import {
  arrivals,
  autoPreview,
  fitThumb,
  IMAGE_MIME,
  previewSize,
  sniffImage,
  autoCopyPick,
  badges,
  collapseLines,
  type Composer,
  composerProblem,
  DEFAULT_MAX_FILE_BYTES,
  type DeviceNames,
  deviceNames,
  draftJson,
  EXPIRY_LABEL,
  filterEntries,
  isLifetime,
  LIFETIME_LABEL,
  LIFETIME_MS,
  clampLifetime,
  lifetimesFor,
  linkTarget,
  listCause,
  type ListCause,
  metaLine,
  newComposer,
  noticeText,
  parseDevices,
  parseFileStep,
  parseList,
  parsePasteText,
  parsePrepared,
  parseSummary,
  parseUploadStep,
  pasteErrorText,
  type PasteDevice,
  type PasteSettings,
  type PasteSummary,
  progressText,
  REVEAL_MS,
  ROOT_TEXT,
  type RootState,
  rootStateForError,
  rowActions,
  rowHeading,
  rowPreview,
  safeFileName,
  SECRET_HELP,
  setLifetime,
  setSecret,
  targetChoices,
  toNotify,
  withEntry,
} from "./paste-logic.js";
import { backoffMs, parseWsEvent, PasteSocket, type SocketLike, type WsEvent } from "./paste-socket.js";

/** What the page around the Paste page gives it (main.ts). */
export interface PasteHost {
  readonly session: WebSession;
  /** The idle / 12 h check every action makes first (ends the session when over). */
  alive(): boolean;
  /** A session-level error (session ended, verification, native-only): main ends the session. */
  sessionError(code: string): void;
  /** Tracks a server call, so a lock waits for it to send `session/end`. */
  track<T>(p: Promise<T>): Promise<T>;
  /** Persists the device state (the paste-root HWM, crypto §23.2) after a root step. */
  persistState(): Promise<void>;
  /** Copies `value`; `clear` = the 30 s clipboard clear (Secret pastes). False if the browser refused. */
  copy(value: string, clear: boolean, out: HTMLElement): Promise<boolean>;
  /** `{"t":"vault"}`: the page syncs (debounced there). */
  vaultNudge(): void;
  /** Brings the Paste page to the front (a notification click). */
  showPaste(): void;
  /** Whether the Paste page is the one shown. */
  shown(): boolean;
  readonly settings: { load(): Promise<PasteSettings>; save(s: PasteSettings): Promise<void> };
  /** pvault-wasm `parseWsMessage`: one socket frame as event JSON (never throws). */
  parseFrame(frame: string): string;
}

/** The bits of a page notification the page uses (the Notification API). */
type NoticeCtor = { new (title: string, o: { body: string; tag: string }): { onclick: (() => void) | null; close(): void }; permission: string; requestPermission(): Promise<string> };

function noticeApi(): NoticeCtor | null {
  const n = (globalThis as unknown as { Notification?: NoticeCtor }).Notification;
  return typeof n === "function" ? n : null;
}

// ---- DOM helpers (textContent only, classes only) ---------------------------------------------------

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls !== undefined) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

function button(text: string, cls: string, onClick: () => void, testId?: string): HTMLButtonElement {
  const b = el("button", cls, text);
  b.type = "button";
  if (testId !== undefined) b.setAttribute("data-testid", testId);
  b.addEventListener("click", onClick);
  return b;
}

function note(tone: "danger" | "attention" | "safe" | "progress", text: string): HTMLElement {
  const p = el("div", `msg msg-${tone} msg-small`);
  p.setAttribute("role", tone === "danger" || tone === "attention" ? "alert" : "status");
  p.append(el("span", "msg-text", text));
  return p;
}

function textOf(code: string): string {
  return pasteErrorText(code) ?? errorText(code).text;
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

/** A synchronous WASM call that fails `busy` while an async one runs: retried for up to 15 s. */
async function whenFree<T>(f: () => T): Promise<T> {
  const end = Date.now() + 15_000;
  for (;;) {
    try {
      return f();
    } catch (e) {
      if (codeOf(e) !== "busy" || Date.now() > end) throw e;
    }
    await sleep(40);
  }
}

const SESSION_ACTIONS = new Set(["session", "verify", "native", "reenrol"]);

/** A row's transient message, kept across re-renders. */
interface RowNote {
  readonly tone: "danger" | "attention" | "safe" | "progress";
  readonly text: string;
}

/** The wire of the page's socket: `wss://<own host>/v1/ws` (cookie auth, api §18.5). */
function openSocket(): SocketLike {
  const ws = new WebSocket(`wss://${location.host}/v1/ws`);
  return {
    close: (code) => ws.close(code),
    onOpen: (fn) => ws.addEventListener("open", () => fn()),
    onMessage: (fn) => ws.addEventListener("message", (e) => fn(e.data)),
    onClose: (fn) => ws.addEventListener("close", (e) => fn(e.code)),
  };
}

export class PasteController {
  private stopped = false;
  private rootState: RootState = "starting";
  private entries: PasteSummary[] = [];
  /** Ids seen in a completed list (arrivals are the rest, §5.2/§5.3). */
  private known = new Set<string>();
  private lastSeq: number | null = null;
  private listed = false;
  private devices: readonly PasteDevice[] = [];
  private names: DeviceNames = new Map();
  private me = "";
  private maxFileBytes = DEFAULT_MAX_FILE_BYTES;
  /** The server's paste lifetime cap in seconds (D90, paste.md §2); null = none or not known. */
  private maxLifetimeS: number | null = null;
  private settings: PasteSettings;
  private composer: Composer;
  private file: File | null = null;
  private query = "";
  /** Revealed Secret text (or just the masked names) by paste id, until the time given (§6). */
  private revealed = new Map<string, { readonly text: string | null; readonly until: number }>();
  private expanded = new Set<string>();
  private confirming: string | null = null;
  private rowNotes = new Map<string, RowNote>();
  private busyRows = new Set<string>();
  /**
   * Image thumbnails (§10): a `<canvas>` per paste id, drawn from the browser's own decoder
   * (`createImageBitmap`, the viewer's CSP has `img-src 'self'`, api §1.10, so no `blob:` image).
   * RAM only, dropped with the page; Secret ones only while revealed (`secretThumbs`).
   */
  private thumbs = new Map<string, HTMLCanvasElement>();
  private secretThumbs = new Map<string, HTMLCanvasElement>();
  /** Images that can't be previewed (format, caps, decoder): shown as files. */
  private noPreview = new Set<string>();
  private previewing = new Set<string>();
  /** One preview decode at a time (§14 spirit; the WASM allows 2 downloads). */
  private previewQueue: Promise<void> = Promise.resolve();
  private listing: Promise<void> | null = null;
  private listAgain: { trigger: "unlock" | "nudge" | "other"; seq: number | null } | null = null;
  private listFailures = 0;
  private timers = new Set<ReturnType<typeof setTimeout>>();
  private socket: PasteSocket;
  private sending = false;

  // The page's persistent nodes (the composer keeps what is typed across re-renders).
  readonly root = el("section", "paste");
  private readonly banner = el("div", "paste-banner");
  private readonly listBox = el("div", "paste-rows");
  private readonly listHead = el("p", "list-head");
  private readonly composerOut = el("div", "paste-out");
  private readonly text = el("textarea", "input paste-text");
  private readonly fileInput = el("input", "paste-file-input");
  private readonly fileChip = el("div", "paste-file");
  private readonly titleInput = el("input", "input paste-title");
  private readonly targetSelect = el("select", "input paste-select");
  private readonly lifetimeSelect = el("select", "input paste-select");
  private readonly secretBox = el("input");
  private readonly onceBox = el("input");
  private readonly pinBox = el("input");
  private readonly sendBtn = el("button", "btn btn-primary", "Send");
  private readonly settingsBox = el("div", "paste-settings");
  private readonly filterInput = el("input", "search-input paste-filter");

  constructor(private readonly host: PasteHost) {
    this.settings = { notifications: false, autoCopy: false, defaultLifetime: "7d" };
    this.composer = newComposer(this.settings);
    this.socket = new PasteSocket({
      open: openSocket,
      parse: (frame) => {
        try {
          return parseWsEvent(this.host.parseFrame(frame));
        } catch {
          return { t: "ignored" };
        }
      },
      onEvent: (e) => this.onSocket(e),
      onSessionGone: () => this.host.sessionError("session_ended"),
      refresh: () => this.host.track(this.host.session.ensureFresh()),
      onPoll: () => void this.list("other", null),
      setTimer: (fn, ms) => setTimeout(fn, ms),
      clearTimer: (t) => clearTimeout(t as ReturnType<typeof setTimeout>),
      now: () => Date.now(),
      random: () => Math.random(),
    });
    this.build();
  }

  // ---- lifecycle --------------------------------------------------------------------------------

  /** After sign-in: settings, the paste root, devices, the first list, then the socket. */
  async start(): Promise<void> {
    try {
      this.settings = await this.host.settings.load();
    } catch {
      // Defaults (everything off).
    }
    if (this.stopped) return;
    this.composer = this.newComposer();
    this.syncComposer();
    this.renderSettings();
    await this.openRoot();
  }

  /** Lock, sign-out, leaving the page: socket closed, timers cleared, everything shown dropped. */
  stop(): void {
    if (this.stopped) return;
    this.stopped = true;
    this.socket.stop();
    for (const t of this.timers) clearTimeout(t);
    this.timers.clear();
    this.entries = [];
    this.known.clear();
    this.revealed.clear();
    this.thumbs.clear();
    this.secretThumbs.clear();
    this.file = null;
    this.text.value = "";
    this.titleInput.value = "";
    this.fileInput.value = "";
    this.root.replaceChildren();
  }

  /** The token expiry the live socket authenticated with (its `ready`), and the last one restarted for. */
  private socketTokenExpiry: number | null = null;
  private restartedFor: number | null = null;

  /**
   * Called every second with the session's token expiry (null while the session is busy): a token
   * newer than the one the socket authenticated with means a refresh happened (main's `ensureFresh`
   * or one inside another call), so the socket reconnects with the new cookie (api §18.5, paste §3;
   * review M2). At most one reconnect per new token.
   */
  checkToken(expiresAt: number | null): void {
    if (this.stopped || expiresAt === null || this.socketTokenExpiry === null || !this.socket.live) return;
    if (expiresAt > this.socketTokenExpiry && expiresAt !== this.restartedFor) {
      this.restartedFor = expiresAt;
      this.socket.restart();
    }
  }

  /** The page shows another view: revealed Secrets are masked again (§6 "until the view changes"). */
  hidden(): void {
    if (this.revealed.size > 0 || this.secretThumbs.size > 0) {
      this.revealed.clear();
      this.secretThumbs.clear();
      this.renderList();
    }
  }

  /** How many sockets were opened (for the status line in tests). */
  get socketsOpened(): number {
    return this.socket.opened;
  }

  get live(): boolean {
    return this.socket.live;
  }

  private later(fn: () => void, ms: number): void {
    const t = setTimeout(() => {
      this.timers.delete(t);
      if (!this.stopped) fn();
    }, ms);
    this.timers.add(t);
  }

  private async openRoot(): Promise<void> {
    if (this.stopped) return;
    this.rootState = "starting";
    this.renderList();
    try {
      await this.host.track(this.host.session.ensurePasteRoot());
      await this.host.persistState().catch(() => undefined);
    } catch (e) {
      if (this.stopped) return;
      const code = codeOf(e);
      const st = rootStateForError(code);
      if (st !== null) {
        await this.host.persistState().catch(() => undefined);
        this.rootState = st;
        this.renderList();
        return;
      }
      if (this.fatal(code)) return;
      this.rootState = "unavailable";
      this.renderList();
      this.later(() => void this.openRoot(), backoffMs(this.listFailures++, Math.random()));
      return;
    }
    if (this.stopped) return;
    this.rootState = "ready";
    this.listFailures = 0;
    await this.loadDevices();
    try {
      this.maxFileBytes = await this.host.track(this.host.session.pasteMaxFileBytes());
    } catch {
      this.maxFileBytes = DEFAULT_MAX_FILE_BYTES;
    }
    try {
      this.maxLifetimeS = await this.host.track(this.host.session.pasteMaxLifetimeS());
    } catch {
      this.maxLifetimeS = null;
    }
    if (this.stopped) return;
    this.applyCap();
    await this.list("unlock", null);
    if (!this.stopped) this.socket.start();
  }

  /** True when `code` ended the session (main handles it). */
  private fatal(code: string): boolean {
    if (!SESSION_ACTIONS.has(errorText(code).action)) return false;
    this.host.sessionError(code);
    return true;
  }

  private async loadDevices(): Promise<void> {
    try {
      const d = parseDevices(await this.host.track(this.host.session.pasteDevices()));
      if (d !== null) {
        this.devices = d.devices;
        this.names = deviceNames(d.devices);
        this.me = d.me;
      }
    } catch (e) {
      // No names (an older server): "another device", and no targets but "all my devices".
      this.fatal(codeOf(e));
    }
    this.renderTargets();
  }

  // ---- delivery (§3) ------------------------------------------------------------------------------

  private onSocket(e: WsEvent): void {
    if (this.stopped || this.rootState !== "ready") return;
    if (e.t === "vault") {
      this.host.vaultNudge();
      return;
    }
    if (e.t === "paste") {
      if (this.lastSeq === null || e.seq > this.lastSeq) void this.list("nudge", e.seq);
      return;
    }
    if (e.t === "ready") {
      this.socketTokenExpiry = e.token_expires_at;
      // A (re)connect: catch up on what changed while the socket was down; a new device may be there.
      if (this.lastSeq === null || e.seq !== this.lastSeq) void this.list("other", null);
    }
  }

  /** Lists (serially: one at a time, the newest request runs after) and applies the arrival rules. */
  private list(trigger: "unlock" | "nudge" | "other", nudgeSeq: number | null): Promise<void> {
    if (this.listing !== null) {
      // Keep the strongest reason for the next list: a nudge's seq beats a poll.
      if (this.listAgain === null || trigger === "nudge" || trigger === "unlock") this.listAgain = { trigger, seq: nudgeSeq };
      return this.listing;
    }
    const run = async (): Promise<void> => {
      let next: { trigger: "unlock" | "nudge" | "other"; seq: number | null } | null = { trigger, seq: nudgeSeq };
      while (next !== null && !this.stopped) {
        const cur = next;
        this.listAgain = null;
        await this.listOnce(cur.trigger, cur.seq);
        next = this.listAgain;
      }
    };
    this.listing = run().finally(() => {
      this.listing = null;
    });
    return this.listing;
  }

  private async listOnce(trigger: "unlock" | "nudge" | "other", nudgeSeq: number | null): Promise<void> {
    if (this.rootState !== "ready") return;
    let json: string;
    try {
      json = await this.host.track(this.host.session.listPastes());
    } catch (e) {
      if (this.stopped) return;
      const code = codeOf(e);
      if (this.fatal(code)) return;
      const st = rootStateForError(code);
      if (st !== null) {
        this.rootState = st;
        this.socket.stop();
        this.renderList();
        return;
      }
      // §14: a failed list is retried with back-off 1–30 s (any `ready` lists again too).
      this.later(() => void this.list("other", null), backoffMs(this.listFailures++, Math.random()));
      this.renderList(textOf("paste_unavailable"));
      return;
    }
    if (this.stopped) return;
    const l = parseList(json);
    if (l === null) {
      this.later(() => void this.list("other", null), backoffMs(this.listFailures++, Math.random()));
      return;
    }
    this.listFailures = 0;
    const cause: ListCause = this.listed ? listCause(trigger, nudgeSeq, this.lastSeq) : "unlock";
    const fresh = arrivals(l.entries, this.known);
    this.entries = [...l.entries];
    this.known = new Set(l.entries.map((s) => s.pasteId));
    if (l.seq !== null) this.lastSeq = l.seq;
    this.listed = true;
    // Gone from the list: their reveal and row state go too.
    for (const id of [...this.revealed.keys()]) if (!this.known.has(id)) this.revealed.delete(id);
    this.renderList();
    this.notify(toNotify(fresh, cause, this.settings.notifications));
    const pick = autoCopyPick(fresh, cause, this.settings.autoCopy);
    if (pick !== null) void this.autoCopy(pick);
  }

  // ---- notifications (§5.2) and auto-copy (§5.3) -----------------------------------------------------

  private notify(list: readonly PasteSummary[]): void {
    const N = noticeApi();
    if (list.length === 0 || N === null || N.permission !== "granted") return;
    // The newest few; never content, a title, a name or a URL (§5.2).
    for (const s of list.slice(0, 3)) {
      try {
        const n = new N("Password Vault", { body: noticeText(s, this.names), tag: `paste-${s.pasteId}` });
        n.onclick = () => {
          window.focus();
          this.host.showPaste();
          n.close();
        };
      } catch {
        // Not allowed here: the list shows it.
      }
    }
  }

  /** §5.3, only while the page has focus (a page can't write the clipboard otherwise). */
  private async autoCopy(s: PasteSummary): Promise<void> {
    if (!document.hasFocus() || !this.host.alive()) return;
    let target = s;
    if (s.oneTime && !s.taken) {
      if (!s.toThisDevice) return;
      const taken = await this.take(s, false);
      if (taken === null) return;
      target = taken;
      // A one-time file stays taken (Save as), never copied (§15).
      if (target.kind !== "text") return;
    }
    if (target.kind !== "text") return;
    try {
      const v = parsePasteText(await this.host.track(this.host.session.pasteText(target.pasteId, true)));
      if (v === null || this.stopped || !document.hasFocus() || !this.host.alive()) return;
      await this.copied(target, v);
    } catch (e) {
      this.fatal(codeOf(e));
    }
  }

  // ---- building the page ----------------------------------------------------------------------------

  private build(): void {
    this.root.setAttribute("aria-label", "Paste");
    this.root.setAttribute("data-testid", "paste-page");

    // Composer (§4, §8.7): text, file (picker, drag-and-drop, paste), title, target, lifetime, flags.
    const form = el("form", "paste-composer");
    form.noValidate = true;
    form.setAttribute("data-testid", "paste-composer");
    const tl = el("label", "label", "New paste");
    tl.htmlFor = "paste-text";
    this.text.id = "paste-text";
    this.text.rows = 4;
    this.text.spellcheck = false;
    this.text.autocomplete = "off";
    this.text.placeholder = "Type or paste text, or drop a file here";
    this.text.addEventListener("input", () => this.clearComposerOut());

    this.fileInput.type = "file";
    this.fileInput.id = "paste-file";
    this.fileInput.setAttribute("data-testid", "paste-file-input");
    this.fileInput.addEventListener("change", () => {
      const f = this.fileInput.files?.[0] ?? null;
      this.setFile(f);
    });
    const fileLabel = el("label", "btn btn-sm paste-file-btn", "Choose file…");
    fileLabel.htmlFor = "paste-file";

    const titleLabel = el("label", "label", "Title (optional)");
    titleLabel.htmlFor = "paste-title-in";
    this.titleInput.id = "paste-title-in";
    this.titleInput.maxLength = 256;
    this.titleInput.autocomplete = "off";
    this.titleInput.addEventListener("input", () => {
      this.composer = { ...this.composer, title: this.titleInput.value };
    });

    const targetLabel = el("label", "label", "Send to");
    targetLabel.htmlFor = "paste-target";
    this.targetSelect.id = "paste-target";
    this.targetSelect.addEventListener("change", () => {
      const v = this.targetSelect.value;
      this.composer = { ...this.composer, target: v === "" ? null : v };
    });

    const lifeLabel = el("label", "label", "Lifetime");
    lifeLabel.htmlFor = "paste-lifetime";
    this.lifetimeSelect.id = "paste-lifetime";
    this.lifetimeOptions();
    this.lifetimeSelect.addEventListener("change", () => {
      const v = this.lifetimeSelect.value;
      if (isLifetime(v)) this.composer = setLifetime(this.composer, v);
    });

    const check = (box: HTMLInputElement, id: string, text: string, on: (v: boolean) => void): HTMLElement => {
      box.type = "checkbox";
      box.id = id;
      box.className = "paste-check";
      box.addEventListener("change", () => on(box.checked));
      const lab = el("label", "paste-flag");
      lab.htmlFor = id;
      lab.append(box, text);
      return lab;
    };
    const flags = el("div", "paste-flags");
    flags.append(
      check(this.secretBox, "paste-secret", "Secret", (v) => {
        this.composer = setSecret(this.composer, v);
        this.syncComposer();
      }),
      check(this.onceBox, "paste-once", "One-time", (v) => {
        this.composer = { ...this.composer, once: v };
      }),
      check(this.pinBox, "paste-pin", "Pin", (v) => {
        this.composer = { ...this.composer, pinned: v };
      }),
    );

    this.sendBtn.type = "submit";
    this.sendBtn.setAttribute("data-testid", "paste-send");

    const fields = el("div", "paste-fields");
    const fbox = (label: HTMLElement, input: HTMLElement): HTMLElement => {
      const b = el("div", "fieldbox");
      b.append(label, input);
      return b;
    };
    fields.append(fbox(titleLabel, this.titleInput), fbox(targetLabel, this.targetSelect), fbox(lifeLabel, this.lifetimeSelect));
    const fileRow = el("div", "paste-file-row");
    fileRow.append(fileLabel, this.fileInput, this.fileChip);
    const actions = el("div", "actions");
    actions.append(this.sendBtn);
    form.append(tl, this.text, fileRow, fields, flags, el("p", "hint paste-help", SECRET_HELP), actions, this.composerOut);
    form.addEventListener("submit", (ev) => {
      ev.preventDefault();
      void this.send();
    });
    // Drag-and-drop onto the composer.
    form.addEventListener("dragover", (ev) => {
      if (ev.dataTransfer?.types.includes("Files")) ev.preventDefault();
    });
    form.addEventListener("drop", (ev) => {
      const f = ev.dataTransfer?.files[0];
      if (f === undefined) return;
      ev.preventDefault();
      this.setFile(f);
    });
    // A file pasted into the text box becomes the file (an image from the clipboard).
    this.text.addEventListener("paste", (ev) => {
      const f = ev.clipboardData?.files[0];
      if (f !== undefined && (ev.clipboardData?.getData("text/plain") ?? "") === "") {
        ev.preventDefault();
        this.setFile(f);
      }
    });

    // Filter (§5.1): over the decrypted list's text, titles and file names, client-side.
    const search = el("label", "search paste-search");
    this.filterInput.type = "search";
    this.filterInput.placeholder = "Filter pastes";
    this.filterInput.setAttribute("aria-label", "Filter pastes");
    this.filterInput.autocomplete = "off";
    this.filterInput.spellcheck = false;
    this.filterInput.addEventListener("input", () => {
      this.query = this.filterInput.value;
      this.renderList();
    });
    search.append(this.filterInput);
    this.listHead.setAttribute("role", "status");
    this.listBox.setAttribute("data-testid", "paste-list");

    const listSec = el("div", "paste-listsec");
    listSec.append(this.banner, search, this.listHead, this.listBox);
    this.settingsBox.setAttribute("data-testid", "paste-settings");
    this.root.append(form, listSec, this.settingsBox);
    this.syncComposer();
    this.renderTargets();
    this.renderSettings();
    this.renderList();
  }

  /**
   * Ctrl+V outside a text field (§4): the clipboard's text or file fills the composer; it never sends
   * by itself. main.ts calls this for `paste` events on the document while this page is shown.
   */
  pasteIntoComposer(ev: ClipboardEvent): void {
    const t = ev.target;
    if (t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement) return;
    if (t instanceof HTMLElement && t.isContentEditable) return;
    const data = ev.clipboardData;
    if (data === null || this.stopped || this.rootState !== "ready") return;
    const f = data.files[0];
    const text = data.getData("text/plain");
    if (text !== "") {
      ev.preventDefault();
      this.setFile(null);
      this.text.value = text;
      this.text.focus();
    } else if (f !== undefined) {
      ev.preventDefault();
      this.setFile(f);
    }
  }

  private setFile(f: File | null): void {
    this.file = f;
    this.clearComposerOut();
    if (f === null) {
      this.fileInput.value = "";
      this.fileChip.replaceChildren();
      return;
    }
    const name = el("span", "paste-file-name", `${safeFileName(f.name, Date.now())} · ${f.size.toLocaleString("en")} bytes`);
    const remove = button("Remove", "btn-link", () => this.setFile(null), "paste-file-remove");
    this.fileChip.replaceChildren(name, remove);
    const problem = composerProblem("", f, this.maxFileBytes);
    if (problem !== null) this.composerOut.replaceChildren(note("attention", textOf(problem)));
  }

  private clearComposerOut(): void {
    if (!this.sending) this.composerOut.replaceChildren();
  }

  /** A fresh composer from the settings, its lifetime within the server's cap (D90). */
  private newComposer(): Composer {
    const c = newComposer(this.settings);
    return { ...c, lifetime: clampLifetime(c.lifetime, this.maxLifetimeS) };
  }

  /** The composer's lifetime choices: only what the server's cap allows (D90, paste.md §2). */
  private lifetimeOptions(): void {
    this.lifetimeSelect.replaceChildren(
      ...lifetimesFor(this.maxLifetimeS).map((l) => {
        const o = el("option", undefined, LIFETIME_LABEL[l]);
        o.value = l;
        return o;
      }),
    );
  }

  /** The cap became known: the choices, the composer's lifetime and the settings follow it. */
  private applyCap(): void {
    this.lifetimeOptions();
    this.composer = { ...this.composer, lifetime: clampLifetime(this.composer.lifetime, this.maxLifetimeS) };
    this.syncComposer();
    this.renderSettings();
  }

  /** The composer's controls from `this.composer` (after Secret turned one-time and 10 min on). */
  private syncComposer(): void {
    this.secretBox.checked = this.composer.secret;
    this.onceBox.checked = this.composer.once;
    this.pinBox.checked = this.composer.pinned;
    this.lifetimeSelect.value = this.composer.lifetime;
    this.titleInput.value = this.composer.title;
    this.targetSelect.value = this.composer.target ?? "";
  }

  private renderTargets(): void {
    const keep = this.composer.target;
    const all = el("option", undefined, "All my devices");
    all.value = "";
    this.targetSelect.replaceChildren(all);
    for (const d of targetChoices(this.devices, this.me)) {
      const o = el("option", undefined, d.name);
      o.value = d.deviceId;
      this.targetSelect.append(o);
    }
    if (keep !== null && !this.devices.some((d) => d.deviceId === keep)) this.composer = { ...this.composer, target: null };
    this.targetSelect.value = this.composer.target ?? "";
  }

  // ---- sending (§4) ------------------------------------------------------------------------------------

  private async send(): Promise<void> {
    if (this.sending || this.stopped || !this.host.alive()) return;
    if (this.rootState !== "ready") {
      this.composerOut.replaceChildren(note("attention", textOf("paste_unavailable")));
      return;
    }
    const file = this.file;
    const text = this.text.value;
    const problem = composerProblem(text, file, this.maxFileBytes);
    if (problem !== null) {
      this.composerOut.replaceChildren(note("attention", textOf(problem)));
      return;
    }
    this.sending = true;
    this.sendBtn.disabled = true;
    this.composerOut.replaceChildren(note("progress", file ? "Reading the file…" : "Sending…"));
    let content: Uint8Array;
    try {
      content = file ? new Uint8Array(await file.arrayBuffer()) : new TextEncoder().encode(text);
    } catch {
      this.sendDone(note("attention", textOf("paste_file_unreadable")));
      return;
    }
    const mime = file ? (file.type !== "" ? file.type : "application/octet-stream") : "";
    const draft = draftJson(this.composer, file ? { name: safeFileName(file.name, Date.now()), mime } : null, this.maxFileBytes);
    let prepared: { readonly pasteId: string; readonly autoSecret: boolean } | null;
    try {
      // `preparePaste` takes (copies, then zeroes) the array only once the session is free; on `busy`
      // it is left as it was, so the retry seals the real content (pvault-wasm `read_taking`). Zeroed
      // here when we give up. The core seals (§11).
      prepared = parsePrepared(await whenFree(() => this.host.session.preparePaste(draft, content)));
    } catch (e) {
      const code = codeOf(e);
      if (!this.fatal(code)) this.sendDone(note("attention", textOf(code)));
      return;
    } finally {
      content.fill(0);
    }
    if (prepared === null) {
      this.sendDone(note("attention", textOf("protocol")));
      return;
    }
    // Upload in steps (create, 8 MiB parts, complete), so other calls run between them (§15).
    try {
      for (let i = 0; ; i++) {
        if (this.stopped) return;
        const step = parseUploadStep(await this.host.track(this.host.session.uploadPasteStep(prepared.pasteId)));
        if (step === null) throw new Error("protocol");
        if (step.done) break;
        if (file) this.composerOut.replaceChildren(note("progress", progressText("Uploading", step.sent, step.total)));
        if (i > 100_000) throw new Error("protocol");
      }
    } catch (e) {
      const code = codeOf(e);
      try {
        await whenFree(() => this.host.session.dropPreparedPaste(prepared.pasteId));
      } catch {
        // Gone already.
      }
      if (!this.fatal(code)) this.sendDone(note("attention", textOf(code)));
      return;
    }
    // Sent: the composer back to the device defaults; its own paste shows at once (§4).
    // A file send leaves any typed text in the box (it wasn't sent).
    if (!file) this.text.value = "";
    this.setFile(null);
    // Back to the device defaults (§2), "all my devices" included.
    this.composer = this.newComposer();
    this.syncComposer();
    const msg = prepared.autoSecret ? "Marked Secret: it matches a vault entry. Sent." : "Sent.";
    this.sendDone(note("safe", msg));
    await this.list("other", null);
  }

  private sendDone(n: HTMLElement): void {
    this.sending = false;
    this.sendBtn.disabled = false;
    this.composerOut.replaceChildren(n);
  }

  // ---- the list (§5.1) ------------------------------------------------------------------------------

  private renderList(problem?: string): void {
    if (this.stopped) return;
    this.renderBanner(problem);
    const now = Date.now();
    // Expired ones go before the server's GC nudge (§2 lifetime).
    const live = this.entries.filter((s) => s.expiresAt === null || s.expiresAt > now);
    const shown = filterEntries(live, this.query);
    if (this.rootState !== "ready") {
      this.listHead.textContent = "";
      this.listBox.replaceChildren();
      return;
    }
    this.listHead.textContent =
      !this.listed ? "Loading pastes…" : this.query.trim() === "" ? (live.length === 1 ? "1 paste" : `${live.length} pastes`) : `${shown.length} of ${live.length} pastes`;
    if (this.listed && live.length === 0) {
      const empty = el("p", "hint paste-empty", "No pastes yet. Send one from here or another device.");
      empty.setAttribute("data-testid", "paste-empty");
      this.listBox.replaceChildren(empty);
      return;
    }
    this.listBox.replaceChildren(...shown.map((s) => this.row(s, now)));
  }

  private renderBanner(problem?: string): void {
    const st = this.rootState;
    if (st === "needs_reset" || st === "rollback_detected") {
      const box = el("div", "msg msg-attention paste-root");
      box.setAttribute("role", "alert");
      box.setAttribute("data-testid", "paste-root-banner");
      box.append(el("span", "msg-text", ROOT_TEXT[st]));
      box.append(button("Reset pastes", "btn btn-sm", () => this.confirmReset(box), "paste-reset"));
      this.banner.replaceChildren(box);
    } else if (st === "starting") {
      this.banner.replaceChildren(note("progress", "Loading pastes…"));
    } else if (st === "unavailable" || problem !== undefined) {
      this.banner.replaceChildren(note("attention", problem ?? textOf("paste_unavailable")));
    } else {
      this.banner.replaceChildren();
    }
  }

  private confirmReset(box: HTMLElement): void {
    const yes = button("Delete every paste and reset", "btn btn-danger btn-sm", () => {
      yes.disabled = true;
      void this.reset();
    }, "paste-reset-confirm");
    const no = button("Cancel", "btn btn-sm", () => this.renderList());
    const row = el("div", "actions");
    row.append(yes, no);
    box.append(row);
  }

  private async reset(): Promise<void> {
    if (!this.host.alive()) return;
    try {
      await this.host.track(this.host.session.resetPasteRoot());
      await this.host.persistState().catch(() => undefined);
    } catch (e) {
      const code = codeOf(e);
      if (!this.fatal(code)) this.renderList(textOf(code));
      return;
    }
    this.entries = [];
    this.known.clear();
    this.lastSeq = null;
    this.listed = false;
    await this.openRoot();
  }

  /**
   * Puts a paste's text on the clipboard through the page's copy (a Secret one with the 30 s clear)
   * and says so on its row (a row note survives the re-render that follows every action).
   */
  private async copied(s: PasteSummary, value: string): Promise<void> {
    const ok = await this.host.copy(value, s.secret === true, el("div"));
    this.say(
      s.pasteId,
      !ok
        ? { tone: "attention", text: errorText("clipboard").text }
        : s.secret === true
          ? { tone: "safe", text: "Copied. The clipboard is cleared after 30 seconds, when this page has focus." }
          : { tone: "safe", text: "Copied." },
      4000,
    );
  }

  private row(s: PasteSummary, now: number): HTMLElement {
    const r = el("article", "paste-row");
    r.setAttribute("data-paste", s.pasteId);
    r.setAttribute("data-testid", "paste-row");
    if (s.secret === true) r.classList.add("paste-secret");
    const rev = this.revealed.get(s.pasteId);
    const revealed = rev !== undefined && rev.until > now;

    const head = el("div", "paste-head");
    head.append(el("span", "paste-heading", rowHeading(s, this.names)));
    for (const b of badges(s, this.names)) {
      const chip = el("span", "paste-badge", b);
      chip.setAttribute("data-testid", "paste-badge");
      head.append(chip);
    }
    r.append(head, el("p", "row-sub paste-meta", metaLine(s, this.names, now)));

    // Body: text (preview or revealed), masked Secret, file name.
    const body = el("div", "paste-body");
    if (revealed && rev.text !== null) {
      const full = this.expanded.has(s.pasteId);
      const c = full ? { text: rev.text, more: false } : collapseLines(rev.text);
      const pre = el("pre", "paste-text-view", c.text);
      pre.setAttribute("data-testid", "paste-revealed");
      body.append(pre);
      if (c.more) body.append(button("Show all", "btn-link", () => this.expand(s.pasteId)));
    } else {
      const p = rowPreview(s);
      if (p !== null) {
        const full = this.expanded.has(s.pasteId);
        const c = s.secret === true || full ? { text: p, more: false } : collapseLines(p);
        const pre = el("pre", s.secret === true ? "paste-text-view paste-masked" : "paste-text-view", c.text);
        if (s.secret === true) pre.setAttribute("aria-label", "Secret, hidden");
        body.append(pre);
        if (c.more) body.append(button("Show all", "btn-link", () => this.expand(s.pasteId)));
        if (s.previewTruncated && s.secret !== true) body.append(el("p", "hint", "Preview shortened. Copy gives the whole text."));
      }
    }
    // Image previews (§10): a non-Secret image ≤ 8 MiB on its own, a larger one on a click; a Secret
    // one only after Reveal.
    if (s.kind === "image" && s.state === "opened" && (s.secret !== true || revealed)) {
      const c = (s.secret === true ? this.secretThumbs : this.thumbs).get(s.pasteId);
      if (c !== undefined) body.append(c);
      else if (this.noPreview.has(s.pasteId)) body.append(el("p", "hint", "No preview for this image. Save it to see it."));
      else if (this.previewing.has(s.pasteId)) body.append(el("p", "hint", "Loading the preview…"));
      else if (s.secret !== true && autoPreview(s)) {
        body.append(el("p", "hint", "Loading the preview…"));
        queueMicrotask(() => void this.preview(s));
      } else if (s.secret !== true) {
        body.append(button("Show preview", "btn-link", () => void this.act(s, () => this.preview(s)), "paste-preview"));
      }
    }
    r.append(body);

    // Actions (§5.1).
    const a = rowActions(s);
    const acts = el("div", "actions paste-actions");
    const busy = this.busyRows.has(s.pasteId);
    const add = (b: HTMLButtonElement | HTMLAnchorElement): void => {
      if (busy && b instanceof HTMLButtonElement) b.disabled = true;
      acts.append(b);
    };
    if (a.take) add(button("Take", "btn btn-sm", () => void this.act(s, () => this.take(s, true)), "paste-take"));
    if (a.reveal && !revealed) add(button("Reveal", "btn btn-sm", () => void this.act(s, () => this.reveal(s)), "paste-reveal"));
    if (revealed) add(button("Hide", "btn btn-sm", () => this.unreveal(s.pasteId), "paste-hide"));
    if (a.copy) add(button("Copy", "btn btn-sm btn-primary", () => void this.act(s, () => this.copyPaste(s)), "paste-copy"));
    if (a.save) add(button("Save as…", "btn btn-sm", () => void this.act(s, () => this.save(s)), "paste-save"));
    const link = a.openLink ? linkTarget(s) : null;
    if (link !== null) {
      // Opened only by the user's click (§10): a plain link, no referrer, no opener.
      const open = el("a", "btn btn-sm paste-open", "Open");
      open.href = link;
      open.target = "_blank";
      open.rel = "noopener noreferrer";
      open.setAttribute("data-testid", "paste-open");
      add(open);
    }
    if (s.state !== "unreadable") {
      add(button(s.pinned ? "Unpin" : "Pin", "btn btn-sm", () => void this.act(s, () => this.pin(s)), "paste-pin"));
      const sel = el("select", "input paste-select paste-expiry");
      sel.setAttribute("aria-label", "Change lifetime");
      sel.setAttribute("data-testid", "paste-expiry");
      const first = el("option", undefined, "Lifetime…");
      first.value = "";
      sel.append(first);
      for (const l of lifetimesFor(this.maxLifetimeS)) {
        const o = el("option", undefined, EXPIRY_LABEL[l]);
        o.value = l;
        sel.append(o);
      }
      if (busy) sel.disabled = true;
      sel.addEventListener("change", () => {
        const v = sel.value;
        if (isLifetime(v)) void this.act(s, () => this.expiry(s, LIFETIME_MS[v]));
      });
      acts.append(sel);
    }
    if (this.confirming === s.pasteId) {
      const q = el("span", "paste-confirm", "Delete on every device?");
      add(button("Delete", "btn btn-sm btn-danger", () => void this.act(s, () => this.remove(s)), "paste-delete-confirm"));
      add(button("Cancel", "btn btn-sm", () => {
        this.confirming = null;
        this.renderList();
      }));
      acts.prepend(q);
    } else {
      add(button("Delete", "btn btn-sm", () => {
        this.confirming = s.pasteId;
        this.renderList();
      }, "paste-delete"));
    }
    r.append(acts);
    const out = el("div", "paste-row-out");
    out.setAttribute("aria-live", "polite");
    const n = this.rowNotes.get(s.pasteId);
    if (n !== undefined) out.append(note(n.tone, n.text));
    r.append(out);
    return r;
  }

  private expand(id: string): void {
    this.expanded.add(id);
    this.renderList();
  }

  private unreveal(id: string): void {
    this.revealed.delete(id);
    this.secretThumbs.delete(id);
    this.renderList();
  }

  private say(id: string, n: RowNote | null, ms = 5000): void {
    if (n === null) this.rowNotes.delete(id);
    else {
      this.rowNotes.set(id, n);
      this.later(() => {
        if (this.rowNotes.get(id) === n) {
          this.rowNotes.delete(id);
          this.renderList();
        }
      }, ms);
    }
    this.renderList();
  }

  /** Runs a row action: the idle check first, one at a time per row, errors as a row note. */
  private async act(s: PasteSummary, f: () => Promise<unknown>): Promise<void> {
    if (this.stopped || !this.host.alive() || this.busyRows.has(s.pasteId)) return;
    this.busyRows.add(s.pasteId);
    this.renderList();
    try {
      await f();
    } catch (e) {
      const code = codeOf(e);
      if (!this.fatal(code)) {
        if (code === "not_found") void this.list("other", null);
        this.say(s.pasteId, { tone: "attention", text: textOf(code) });
      }
    } finally {
      this.busyRows.delete(s.pasteId);
      this.renderList();
    }
  }

  /** Takes a one-time paste (the server deletes it, api §18.4); the taken summary, or null. */
  private async take(s: PasteSummary, show: boolean): Promise<PasteSummary | null> {
    let t: PasteSummary | null;
    try {
      t = parseSummary(JSON.parse(await this.host.track(this.host.session.takePaste(s.pasteId))) as unknown);
    } catch (e) {
      if (!show) {
        this.fatal(codeOf(e));
        return null;
      }
      throw e;
    }
    if (t === null) return null;
    this.entries = withEntry(this.entries, t);
    this.known.add(t.pasteId);
    this.renderList();
    if (show) this.say(t.pasteId, { tone: "safe", text: "Taken: it's gone from your other devices." });
    return t;
  }

  /** Reveal (§6): a Secret text shown for 30 s; a one-time paste is taken first (its content is then here). */
  private async reveal(s: PasteSummary): Promise<void> {
    let cur = s;
    if (s.oneTime && !s.taken && s.state === "not_opened") {
      const t = await this.take(s, false);
      if (t === null) return;
      cur = t;
    }
    let text: string | null = null;
    if (cur.kind === "text") {
      text = parsePasteText(await this.host.track(this.host.session.pasteText(cur.pasteId, true)));
      if (text === null) throw new Error("protocol");
    }
    // A plain file: nothing hidden (Save as). A Secret image: its preview, decoded only now (§6).
    if (text === null && !(cur.kind === "image" && cur.secret === true)) return;
    const until = Date.now() + REVEAL_MS;
    this.revealed.set(cur.pasteId, { text, until });
    this.later(() => {
      const r = this.revealed.get(cur.pasteId);
      if (r !== undefined && r.until <= Date.now()) {
        this.revealed.delete(cur.pasteId);
        this.secretThumbs.delete(cur.pasteId);
        this.renderList();
      }
    }, REVEAL_MS + 50);
    if (text === null) await this.preview(cur);
  }

  /**
   * A thumbnail (§10, orchestrator 2026-11-25): the bytes in 8 MiB steps, the type sniffed from them
   * (never the MIME field; SVG and anything else is a file), the header's sizes within the caps
   * (≤ 8192 a side, ≤ 16 Mpx; a GIF's first frame and its logical screen), then the browser's decoder
   * (`createImageBitmap`, a GIF's first frame) drawn into a `<canvas>` of at most 256 px. The bitmap
   * is closed and the bytes zeroed. A Secret image only after its reveal.
   */
  private preview(s: PasteSummary): Promise<void> {
    if (this.previewing.has(s.pasteId)) return Promise.resolve();
    this.previewing.add(s.pasteId);
    const run = async (): Promise<void> => {
      const secret = s.secret === true;
      if (this.stopped || (secret && !this.isRevealed(s.pasteId))) return;
      let bytes: Uint8Array | null = null;
      try {
        for (let i = 0; ; i++) {
          if (this.stopped) return;
          const st = parseFileStep(await this.host.track(this.host.session.pasteFileStep(s.pasteId, secret)));
          if (st === null) throw new Error("protocol");
          if (st.done) break;
          if (i > 100_000) throw new Error("protocol");
        }
        bytes = await whenFree(() => this.host.session.pasteFileTake(s.pasteId));
        const fmt = sniffImage(bytes);
        const size = fmt === null ? null : previewSize(bytes, fmt);
        if (fmt === null || size === null || typeof createImageBitmap !== "function") {
          this.noPreview.add(s.pasteId);
          return;
        }
        const blob = new Blob([bytes as Uint8Array<ArrayBuffer>], { type: IMAGE_MIME[fmt] });
        bytes.fill(0);
        const bitmap = await createImageBitmap(blob);
        try {
          if (this.stopped || (secret && !this.isRevealed(s.pasteId))) return;
          const t = fitThumb(bitmap.width, bitmap.height);
          const c = el("canvas", "paste-thumb");
          c.width = t.width;
          c.height = t.height;
          c.setAttribute("role", "img");
          c.setAttribute("aria-label", "Image preview");
          c.setAttribute("data-testid", "paste-thumb");
          const ctx = c.getContext("2d");
          if (ctx === null) {
            this.noPreview.add(s.pasteId);
            return;
          }
          ctx.imageSmoothingEnabled = true;
          ctx.imageSmoothingQuality = "high";
          ctx.drawImage(bitmap, 0, 0, t.width, t.height);
          if (secret) this.secretThumbs.set(s.pasteId, c);
          else {
            if (this.thumbs.size >= 64) this.thumbs.delete(this.thumbs.keys().next().value as string);
            this.thumbs.set(s.pasteId, c);
          }
        } finally {
          bitmap.close();
        }
      } catch (e) {
        try {
          await whenFree(() => this.host.session.dropPasteFile(s.pasteId));
        } catch {
          // Nothing held.
        }
        const code = codeOf(e);
        if (!this.fatal(code)) this.noPreview.add(s.pasteId);
      } finally {
        bytes?.fill(0);
        this.previewing.delete(s.pasteId);
        this.renderList();
      }
    };
    const p = this.previewQueue.then(run, run);
    this.previewQueue = p.catch(() => undefined);
    return p;
  }

  private isRevealed(id: string): boolean {
    const r = this.revealed.get(id);
    return r !== undefined && r.until > Date.now();
  }

  /** Copy (§5.1): text only; a one-time paste is taken first; a Secret copy is cleared after 30 s. */
  private async copyPaste(s: PasteSummary): Promise<void> {
    let cur = s;
    if (s.oneTime && !s.taken && s.state === "not_opened") {
      const t = await this.take(s, false);
      if (t === null) return;
      cur = t;
      if (cur.kind !== "text") {
        this.say(cur.pasteId, { tone: "attention", text: "Taken. It's a file: use Save as." });
        return;
      }
    }
    if (cur.kind !== "text") throw new Error("paste_not_text");
    const v = parsePasteText(await this.host.track(this.host.session.pasteText(cur.pasteId, true)));
    if (v === null) throw new Error("protocol");
    if (!this.host.alive()) return;
    await this.copied(cur, v);
  }

  /**
   * "Save as" (§8.7, §10): the file in 8 MiB steps, then a browser download of a `blob:` URL, revoked
   * right after; the name made safe. Never opened. A Secret file: the click is the reveal.
   */
  private async save(s: PasteSummary): Promise<void> {
    const reveal = s.secret === true;
    let bytes: Uint8Array;
    try {
      for (let i = 0; ; i++) {
        if (this.stopped) return;
        const st = parseFileStep(await this.host.track(this.host.session.pasteFileStep(s.pasteId, reveal)));
        if (st === null) throw new Error("protocol");
        if (st.done) break;
        this.rowNotes.set(s.pasteId, { tone: "progress", text: progressText("Downloading", st.received, st.total) });
        this.renderList();
        if (i > 100_000) throw new Error("protocol");
      }
      bytes = await whenFree(() => this.host.session.pasteFileTake(s.pasteId));
    } catch (e) {
      try {
        await whenFree(() => this.host.session.dropPasteFile(s.pasteId));
      } catch {
        // Nothing held.
      }
      this.rowNotes.delete(s.pasteId);
      throw e;
    }
    this.rowNotes.delete(s.pasteId);
    if (this.stopped || !this.host.alive()) {
      bytes.fill(0);
      return;
    }
    const name = safeFileName(s.fileName, Date.now());
    // application/octet-stream whatever the paste says: a download, never rendered.
    const blob = new Blob([bytes as Uint8Array<ArrayBuffer>], { type: "application/octet-stream" });
    bytes.fill(0);
    const url = URL.createObjectURL(blob);
    const a = el("a");
    a.href = url;
    a.download = name;
    a.rel = "noopener";
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    this.say(s.pasteId, { tone: "safe", text: "Saving…" }, 3000);
  }

  private async pin(s: PasteSummary): Promise<void> {
    const t = parseSummary(JSON.parse(await this.host.track(this.host.session.setPastePinned(s.pasteId, !s.pinned))) as unknown);
    if (t !== null) this.entries = withEntry(this.entries, t);
  }

  private async expiry(s: PasteSummary, ms: number | null): Promise<void> {
    const t = parseSummary(JSON.parse(await this.host.track(this.host.session.setPasteExpiry(s.pasteId, ms))) as unknown);
    if (t !== null) this.entries = withEntry(this.entries, t);
    this.say(s.pasteId, { tone: "safe", text: ms === null ? "Kept forever." : "Lifetime changed." }, 3000);
  }

  private async remove(s: PasteSummary): Promise<void> {
    await this.host.track(this.host.session.deletePaste(s.pasteId));
    this.confirming = null;
    this.entries = this.entries.filter((e) => e.pasteId !== s.pasteId);
    this.revealed.delete(s.pasteId);
    this.renderList();
  }

  // ---- settings (§9) ---------------------------------------------------------------------------------

  private renderSettings(): void {
    const box = this.settingsBox;
    const h = el("p", "label", "Paste settings for this browser");
    const toggle = (id: string, text: string, on: boolean, change: (v: boolean, input: HTMLInputElement) => void): HTMLElement => {
      const i = el("input", "paste-check");
      i.type = "checkbox";
      i.id = id;
      i.checked = on;
      i.addEventListener("change", () => change(i.checked, i));
      const lab = el("label", "paste-flag");
      lab.htmlFor = id;
      lab.append(i, text);
      return lab;
    };
    const notif = toggle("paste-set-notify", "Notify me of pastes from my other devices (while this tab is open)", this.settings.notifications, (v, i) => void this.setNotifications(v, i));
    const auto = toggle("paste-set-autocopy", "Copy text pastes from my other devices when they arrive (while this tab has focus)", this.settings.autoCopy, (v) => {
      void this.saveSettings({ ...this.settings, autoCopy: v });
    });
    const lab = el("label", "label", "Default lifetime");
    lab.htmlFor = "paste-set-lifetime";
    const sel = el("select", "input paste-select");
    sel.id = "paste-set-lifetime";
    for (const l of lifetimesFor(this.maxLifetimeS)) {
      const o = el("option", undefined, LIFETIME_LABEL[l]);
      o.value = l;
      sel.append(o);
    }
    sel.value = clampLifetime(this.settings.defaultLifetime, this.maxLifetimeS);
    sel.addEventListener("change", () => {
      const v = sel.value;
      if (!isLifetime(v)) return;
      void this.saveSettings({ ...this.settings, defaultLifetime: v }).then(() => {
        if (!this.composer.lifetimeChosen) {
          this.composer = { ...this.composer, lifetime: v };
          this.syncComposer();
        }
      });
    });
    const fb = el("div", "fieldbox");
    fb.append(lab, sel);
    box.replaceChildren(h, notif, auto, fb);
  }

  /** Notifications need the browser's permission, asked only when the user turns them on (§5.2). */
  private async setNotifications(on: boolean, input: HTMLInputElement): Promise<void> {
    if (on) {
      const N = noticeApi();
      let perm = N?.permission ?? "denied";
      if (N !== null && perm === "default") {
        try {
          perm = await N.requestPermission();
        } catch {
          perm = "denied";
        }
      }
      if (perm !== "granted") {
        input.checked = false;
        this.composerOut.replaceChildren(note("attention", "This browser didn't allow notifications for this page."));
        return;
      }
    }
    await this.saveSettings({ ...this.settings, notifications: on });
  }

  private async saveSettings(s: PasteSettings): Promise<void> {
    this.settings = s;
    try {
      await this.host.settings.save(s);
    } catch {
      // Kept for this page only.
    }
  }
}
