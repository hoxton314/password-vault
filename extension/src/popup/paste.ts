// The popup's "Paste" tab (D72, paste.md §4, §5.1, §6, §8.5, §8.6, §9, §10): a composer on top (text,
// or a file when standalone; target, lifetime, Secret with its one-time + 10 min switch, one-time,
// pin, title), then the list (pinned first, newest first; Secret masked until Reveal), then the
// device's settings. Every action goes to the worker (`paste.*`): standalone it runs in the offscreen
// document's WASM, paired in the desktop app. The list is read again whenever the worker says it
// changed (`pv_paste_seq` in storage.session). DOM via createElement/textContent only; text is shown
// as text, never as HTML (TM-R6), and links open only on a click (§10).

import * as platform from "../platform/index.js";
import * as pastePlatform from "../platform/paste.js";
import { request } from "../shared/client.js";
import { STORAGE } from "../shared/constants.js";
import { el, errorText, replace } from "../shared/dom.js";
import {
  type Composer,
  type DeviceNames,
  type Lifetime,
  type PasteListView,
  type PasteSettings,
  type PasteSummary,
  DEFAULT_SETTINGS,
  autoPreview,
  LIFETIME_LABEL,
  clampLifetime,
  lifetimesFor,
  MAX_TITLE_CHARS,
  REVEAL_MS,
  badges,
  collapseLines,
  composerProblem,
  deviceNames,
  filterEntries,
  kindLabel,
  lifetimeLeft,
  linkTarget,
  newComposer,
  parseDevices,
  parseListView,
  parseSettings,
  relativeTime,
  rowActions,
  rowHeading,
  rowPreview,
  senderLabel,
  setLifetime,
  setSecret,
  targetChoices,
} from "../shared/paste.js";
import { isObj, isStr } from "../shared/validate.js";
import { CopyStatus, clearInMsOf } from "./copy-status.js";
import { btn, note, popupErrorText, sheet } from "./ui.js";

/** The help text of the Secret switch (§6 "Limits, said in the UI's help text"). */
export const SECRET_HELP =
  "Secret pastes are masked everywhere and cleared from the clipboard after 30 seconds. A text that equals a vault entry's secret is marked Secret on its own; a password the vault doesn't hold, or one inside a longer text, isn't detected.";
export const AUTO_SECRET_NOTE = "Marked Secret: it matches a vault entry.";
const DEFAULT_MAX_FILE = 100 * 1024 * 1024;

export interface PasteView {
  readonly node: HTMLElement;
  focus(): void;
  dispose(): void;
}

function errText(code: string): string {
  if (code === "not_found") return "That paste is gone.";
  return code === "unsupported" ? errorText(code) : popupErrorText(code);
}

function select<T extends string>(testid: string, options: ReadonlyArray<readonly [T, string]>, value: T, onChange: (v: T) => void): HTMLSelectElement {
  const s = el("select", { class: "c-input p-select p-paste-select", attrs: { "data-testid": testid } });
  for (const [v, label] of options) s.append(el("option", { text: label, attrs: { value: v } }));
  s.value = value;
  s.addEventListener("change", () => onChange(s.value as T));
  return s;
}

function check(testid: string, label: string, on: boolean, onChange: (v: boolean) => void): { node: HTMLElement; input: HTMLInputElement } {
  const input = el("input", { attrs: { type: "checkbox", "data-testid": testid } });
  input.checked = on;
  input.addEventListener("change", () => onChange(input.checked));
  return { node: el("label", { class: "p-paste-check" }, input, el("span", { text: label })), input };
}

/** The lifetime choices under the server's cap (D90, paste.md §2: "Never" only without one). */
function lifetimeOptions(cap: number | null | undefined): ReadonlyArray<readonly [Lifetime, string]> {
  return lifetimesFor(cap).map((l) => [l, LIFETIME_LABEL[l]] as const);
}

/** The Paste tab. `mode` decides what is offered (files, previews and settings are standalone). */
export function pasteView(mode: "standalone" | "paired"): PasteView {
  let disposed = false;
  let view: PasteListView | null = null;
  let settings: PasteSettings = DEFAULT_SETTINGS;
  let composer: Composer = newComposer(settings);
  let file: File | null = null;
  let query = "";
  const timers = new Set<ReturnType<typeof setTimeout>>();
  /** Revealed Secret texts (paste id → text), dropped after 30 s or when the view changes (§6). */
  const revealed = new Map<string, string>();
  /** Full texts shown on "Show all" (non-Secret only). */
  const expanded = new Map<string, string>();
  /** Thumbnails drawn so far (paste id → canvas), RAM only, dropped with the view (§10). */
  const thumbs = new Map<string, HTMLImageElement>();
  /** Previews being fetched (one download per paste). */
  const drawing = new Set<string>();
  const status = new CopyStatus(null, "paste-status");

  const later = (fn: () => void, ms: number): void => {
    const t = setTimeout(() => {
      timers.delete(t);
      if (!disposed) fn();
    }, ms);
    timers.add(t);
  };

  // --- composer -----------------------------------------------------------------------------------

  const text = el("textarea", {
    class: "c-input p-paste-text",
    attrs: { rows: "3", placeholder: "Text or a link to send to your devices", "data-testid": "paste-text", "aria-label": "Text to send", spellcheck: "false" },
  });
  const fileInput = el("input", { attrs: { type: "file", "data-testid": "paste-file", "aria-label": "File to send" } });
  fileInput.hidden = true;
  const fileLine = el("p", { class: "c-hint p-paste-file", attrs: { "data-testid": "paste-file-name" } });
  fileLine.hidden = true;
  const pickFile =
    mode === "standalone"
      ? btn("File…", "paste-pick-file", () => fileInput.click(), "quiet")
      : null;
  const clearFile = btn("Remove file", "paste-clear-file", () => setFile(null), "quiet");
  clearFile.hidden = true;
  const title = el("input", {
    class: "c-input p-paste-title",
    attrs: { type: "text", maxlength: String(MAX_TITLE_CHARS), placeholder: "Title (optional)", "data-testid": "paste-title", "aria-label": "Title" },
  });
  const secret = check("paste-secret", "Secret", false, (v) => {
    composer = setSecret({ ...composer, title: title.value }, v);
    syncComposer();
  });
  const once = check("paste-once", "One-time", false, (v) => {
    composer = { ...composer, once: v };
  });
  const pin = check("paste-pin", "Pin", false, (v) => {
    composer = { ...composer, pinned: v };
  });
  const lifetime = select("paste-lifetime", lifetimeOptions(null), composer.lifetime, (v) => {
    composer = setLifetime(composer, v);
  });
  // "Send to <device>" (paste.md §2, §4): All my devices, or one device from `paste.devices`
  // (api §18.5a). The names also label senders and targets in the list.
  const target = el("select", { class: "c-input p-select p-paste-select p-paste-target", attrs: { "data-testid": "paste-target", "aria-label": "Send to" } });
  target.append(el("option", { text: "To all my devices", attrs: { value: "" } }));
  target.addEventListener("change", () => {
    composer = { ...composer, target: target.value === "" ? null : target.value };
  });
  let names: DeviceNames = new Map();
  const send = btn("Send", "paste-send", () => void doSend(), "pri");
  const composerMsg = el("div", { class: "p-msg", attrs: { "data-testid": "paste-composer-msg" } });
  const help = el("p", { class: "c-hint p-paste-help", text: SECRET_HELP });
  help.hidden = true;

  function syncComposer(): void {
    target.value = composer.target ?? "";
    secret.input.checked = composer.secret;
    once.input.checked = composer.once;
    pin.input.checked = composer.pinned;
    lifetime.value = composer.lifetime;
    help.hidden = !composer.secret;
  }

  /** The server's cap (D90) as last listed: the composer's choices, its lifetime, the settings. */
  function applyCap(): void {
    const cap = view?.maxLifetimeS;
    lifetime.replaceChildren(...lifetimeOptions(cap).map(([v, label]) => el("option", { text: label, attrs: { value: v } })));
    composer = { ...composer, lifetime: clampLifetime(composer.lifetime, cap) };
    syncComposer();
    renderSettings();
  }

  function setFile(f: File | null): void {
    file = f;
    fileInput.value = "";
    text.disabled = f !== null;
    fileLine.hidden = f === null;
    clearFile.hidden = f === null;
    fileLine.textContent = f ? `${f.name} · ${f.size.toLocaleString()} bytes` : "";
  }
  fileInput.addEventListener("change", () => setFile(fileInput.files?.[0] ?? null));

  async function doSend(): Promise<void> {
    replace(composerMsg);
    const c: Composer = { ...composer, title: title.value };
    const max = view?.maxFileBytes ?? DEFAULT_MAX_FILE;
    const problem = composerProblem(text.value, file, max);
    if (problem) {
      replace(composerMsg, note(errorText(problem), "danger", "paste-send-error"));
      return;
    }
    send.disabled = true;
    replace(composerMsg, note("Sending…"));
    let url: string | null = null;
    try {
      const wire = { secret: c.secret, once: c.once, pinned: c.pinned, lifetime: c.lifetime, lifetimeChosen: c.lifetimeChosen, title: c.title, target: c.target };
      let r;
      if (file) {
        url = URL.createObjectURL(file);
        r = await request({ type: "paste.send", text: null, fileUrl: url, fileName: file.name, fileMime: file.type || "application/octet-stream", composer: wire });
      } else {
        r = await request({ type: "paste.send", text: text.value, fileUrl: null, fileName: null, fileMime: null, composer: wire });
      }
      if (disposed) return;
      if (!r.ok) {
        replace(composerMsg, note(errText(r.error), "danger", "paste-send-error"));
        return;
      }
      const auto = isObj(r.result) && r.result["auto_secret"] === true;
      text.value = "";
      title.value = "";
      setFile(null);
      composer = newComposer(settings);
      syncComposer();
      replace(composerMsg, note(auto ? AUTO_SECRET_NOTE : "Sent to your devices.", auto ? "muted" : "safe", "paste-sent"));
      void load();
    } finally {
      if (url) URL.revokeObjectURL(url);
      send.disabled = false;
    }
  }

  const composerBox = el(
    "section",
    { class: "p-paste-composer", attrs: { "aria-label": "Send a paste" } },
    text,
    fileInput,
    el("div", { class: "p-paste-fileline" }, fileLine, clearFile),
    title,
    el("div", { class: "p-paste-opts" }, secret.node, once.node, pin.node),
    help,
    el("div", { class: "p-paste-row" }, lifetime, target),
    el("div", { class: "p-paste-actions" }, pickFile, send),
    composerMsg,
  );

  // --- list ---------------------------------------------------------------------------------------

  const banner = el("div", { class: "p-paste-banner", attrs: { "data-testid": "paste-banner" } });
  const filter = el("input", {
    class: "p-search-input",
    attrs: { type: "search", placeholder: "Filter pastes", "aria-label": "Filter pastes", "data-testid": "paste-filter" },
  });
  filter.addEventListener("input", () => {
    query = filter.value;
    renderList();
  });
  const list = el("ul", { class: "c-rows p-paste-list", attrs: { "data-testid": "paste-list", "aria-label": "Pastes" } });
  const listBox = el("section", { class: "p-paste-listbox" }, el("div", { class: "p-search-wrap" }, el("div", { class: "p-search" }, filter)), list);

  function row(s: PasteSummary, now: number): HTMLElement {
    const a = rowActions(s, mode);
    const slot = el("div", { class: "p-slot" });
    const body = el("div", { class: "p-paste-body" });
    const meta = [`from ${senderLabel(s, names)}`, relativeTime(s.createdAt, now), lifetimeLeft(s.expiresAt, now), kindLabel(s)].filter((x) => x !== "").join(" · ");
    const shown = revealed.get(s.pasteId) ?? expanded.get(s.pasteId) ?? null;
    const preview = shown ?? rowPreview(s);
    if (preview !== null) {
      const c = collapseLines(preview);
      body.append(el("pre", { class: `p-paste-pre${s.secret === true && shown === null ? " masked" : ""}`, text: c.text, attrs: { "data-testid": "paste-preview" } }));
      if (c.more) body.append(el("p", { class: "c-hint", text: "Longer text: copy it to see all of it." }));
    }
    const thumb = thumbs.get(s.pasteId);
    if (thumb) body.append(thumb);
    // Review fix M2: images up to 8 MiB preview on their own; larger ones on a click.
    else if (a.preview && autoPreview(s)) void drawPreview(s, false, body);
    const actions = el("div", { class: "p-paste-acts" });
    const add = (label: string, testid: string, fn: () => void, kind: "sec" | "quiet" | "dng" = "quiet"): void => {
      actions.append(btn(label, testid, fn, kind));
    };
    if (a.copy) add("Copy", "paste-copy", () => void doCopy(s), "sec");
    if (a.reveal && s.state === "opened") {
      if (revealed.has(s.pasteId)) add("Hide", "paste-hide", () => hide(s.pasteId));
      else add("Reveal", "paste-reveal", () => void doReveal(s, body));
    }
    if (a.take) add(s.secret === true ? "Take and reveal" : "Take", "paste-take", () => void doTake(s));
    if (s.state === "opened" && s.kind === "text" && s.previewTruncated && s.secret !== true && !expanded.has(s.pasteId)) {
      add("Show all", "paste-show-all", () => void doShowAll(s));
    }
    if (a.openLink) {
      const t = linkTarget(s);
      if (t) add("Open link", "paste-open-link", () => void pastePlatform.openTab(t));
    }
    if (a.preview && !autoPreview(s) && !thumbs.has(s.pasteId)) add("Preview", "paste-preview-btn", () => void drawPreview(s, false, body));
    if (a.save) add("Save as…", "paste-save", () => void doSave(s));
    if (a.openInDesktop) add("Open in the desktop app", "paste-open-desktop", () => void request({ type: "desktop.open" }));
    if (s.state !== "unreadable") add(s.pinned ? "Unpin" : "Pin", "paste-pin-toggle", () => void doPin(s));
    if (s.state !== "unreadable" && !s.taken) {
      const lt = select<Lifetime | "">("paste-row-lifetime", [["", "Lifetime…"], ...lifetimeOptions(view?.maxLifetimeS)], "", (v) => {
        if (v !== "") void doExpiry(s, v);
      });
      lt.classList.add("p-paste-lt");
      actions.append(lt);
    }
    add("Delete", "paste-delete", () =>
      sheet(slot, ["Delete this paste?", "It goes from every device."], "Delete", () => void doDelete(s), "paste-delete-sheet"),
    "dng");
    return el(
      "li",
      { class: "p-paste-item", attrs: { "data-testid": "paste-row", "data-paste-id": s.pasteId, "data-state": s.state } },
      el("div", { class: "p-paste-head" }, el("span", { class: "p-paste-t", text: rowHeading(s, names) }), ...badges(s, names).map((b) => el("span", { class: "c-chip p-paste-badge", text: b }))),
      el("p", { class: "c-row-s p-paste-meta", text: meta }),
      body,
      actions,
      slot,
    );
  }

  function renderBanner(): void {
    replace(banner);
    if (!view) return;
    const st = view.state;
    if (st === "needs_reset" || st === "rollback_detected") {
      const lines =
        st === "needs_reset"
          ? "Pastes need a reset: they were sealed for an older key of your account. A reset deletes every paste."
          : "The server served older paste keys than this browser has seen, so pastes are off. A reset makes new ones and deletes every paste.";
      banner.append(
        el(
          "div",
          { class: "c-ban att p-ban" },
          el("div", { class: "c-ban-body" }, el("span", { class: "c-ban-t", text: lines }), mode === "standalone" ? el("div", {}, btn("Reset pastes", "paste-reset", () => void doReset())) : null),
        ),
      );
    } else if (st === "unavailable" || st === "starting" || st === "off") {
      banner.append(note(st === "starting" ? "Loading pastes…" : errorText("paste_unavailable")));
    }
  }

  function renderList(): void {
    if (disposed) return;
    renderBanner();
    if (!view) return;
    const now = Date.now();
    const entries = filterEntries(view.entries, query);
    if (view.entries.length === 0) replace(list, el("li", { class: "c-hint p-empty", text: "No pastes yet.", attrs: { "data-testid": "paste-empty" } }));
    else if (entries.length === 0) replace(list, el("li", { class: "c-hint p-empty", text: "No paste matches the filter." }));
    else replace(list, ...entries.map((s) => row(s, now)));
  }

  /** `refresh`: list on the server first (the tab opening); a change the worker announced reads the last list. */
  async function load(refresh = false): Promise<void> {
    const r = await request({ type: "paste.list", refresh });
    if (disposed) return;
    if (!r.ok) {
      replace(banner, note(errText(r.error), "danger", "paste-list-error"));
      return;
    }
    const v = parseListView(r.result, mode);
    if (!v) {
      replace(banner, note(errorText("bad_reply"), "danger"));
      return;
    }
    const capChanged = view?.maxLifetimeS !== v.maxLifetimeS;
    view = v;
    if (capChanged) applyCap();
    // Delivery as the list says it: live (socket) or catch-up (polling, or the desktop app's own).
    node.setAttribute("data-live", String(v.live));
    // Contents of pastes that are no longer listed go at once.
    const ids = new Set(v.entries.map((e) => e.pasteId));
    for (const m of [revealed, expanded, thumbs] as Array<Map<string, unknown>>) for (const k of [...m.keys()]) if (!ids.has(k)) m.delete(k);
    renderList();
  }

  // --- actions ------------------------------------------------------------------------------------

  async function doCopy(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.copy", pasteId: s.pasteId, take: s.oneTime && !s.taken });
    if (disposed) return;
    if (!r.ok) status.error(r.error === "not_found" ? "paste_gone" : r.error);
    else if (isObj(r.result) && r.result["clearInMs"] === null) status.say("Copied.");
    else status.copied("Paste", clearInMsOf(r.result));
    void load();
  }

  function hide(id: string): void {
    revealed.delete(id);
    renderList();
  }

  async function doReveal(s: PasteSummary, body: HTMLElement): Promise<void> {
    if (s.kind === "image") {
      await drawPreview(s, true, body);
      return;
    }
    const r = await request({ type: "paste.text", pasteId: s.pasteId, reveal: true });
    if (disposed) return;
    if (!r.ok || !isObj(r.result) || !isStr(r.result["text"], 2_000_000)) {
      status.error(r.ok ? "bad_reply" : r.error);
      return;
    }
    revealed.set(s.pasteId, r.result["text"]);
    renderList();
    // §6: shown until the view changes or 30 s pass.
    later(() => hide(s.pasteId), REVEAL_MS);
  }

  async function doShowAll(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.text", pasteId: s.pasteId, reveal: false });
    if (disposed) return;
    if (!r.ok || !isObj(r.result) || !isStr(r.result["text"], 2_000_000)) {
      status.error(r.ok ? "bad_reply" : r.error);
      return;
    }
    expanded.set(s.pasteId, r.result["text"]);
    renderList();
  }

  async function doTake(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.take", pasteId: s.pasteId });
    if (disposed) return;
    if (!r.ok) {
      status.error(r.error === "not_found" ? "paste_gone" : r.error);
      void load();
      return;
    }
    await load();
    // A Secret one-time paste: "Take and reveal".
    const now = view?.entries.find((e) => e.pasteId === s.pasteId);
    if (now?.secret === true && now.kind === "text") {
      const body = list.querySelector(`[data-paste-id="${now.pasteId}"] .p-paste-body`);
      if (body instanceof HTMLElement) await doReveal(now, body);
    }
  }

  async function doPin(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.pin", pasteId: s.pasteId, pinned: !s.pinned });
    if (!r.ok && !disposed) status.error(r.error);
    void load();
  }

  async function doExpiry(s: PasteSummary, l: Lifetime): Promise<void> {
    const r = await request({ type: "paste.expiry", pasteId: s.pasteId, lifetime: l });
    if (!r.ok && !disposed) status.error(r.error);
    void load();
  }

  async function doDelete(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.delete", pasteId: s.pasteId });
    if (!r.ok && !disposed) status.error(r.error);
    revealed.delete(s.pasteId);
    void load();
  }

  async function doReset(): Promise<void> {
    const r = await request({ type: "paste.reset" });
    if (!r.ok && !disposed) status.error(r.error);
    void load();
  }

  async function doSave(s: PasteSummary): Promise<void> {
    const r = await request({ type: "paste.save", pasteId: s.pasteId });
    if (disposed) return;
    if (!r.ok || !isObj(r.result) || !isStr(r.result["url"], 256, 1) || !isStr(r.result["name"], 256, 1)) {
      status.error(r.ok ? "bad_reply" : r.error);
      return;
    }
    const url = r.result["url"];
    const a = el("a", { attrs: { href: url, download: r.result["name"] } });
    a.click();
    // Revoked right after the download started (§8.7 pattern); the offscreen side revokes it anyway.
    setTimeout(() => void request({ type: "paste.revoke", url }), 1_000);
    status.say("Saving…");
  }

  /**
   * §10: the offscreen document decodes (sniffed type, sizes within the caps, the browser's decoder,
   * first frame) and hands back a still PNG thumbnail as a data URL, kept for the unlock period
   * (not a Secret one's). Shown here as an `<img>`.
   */
  async function drawPreview(s: PasteSummary, reveal: boolean, body: HTMLElement): Promise<void> {
    if (thumbs.has(s.pasteId) || drawing.has(s.pasteId)) return;
    drawing.add(s.pasteId);
    try {
      const r = await request({ type: "paste.preview", pasteId: s.pasteId, reveal });
      if (disposed || !r.ok || !isObj(r.result)) {
        if (!r.ok && !disposed) status.error(r.error);
        return;
      }
      const thumb = r.result["thumb"];
      if (!isStr(thumb, 4_000_000, 1) || !thumb.startsWith("data:image/png;base64,")) return;
      const img = el("img", { class: "p-paste-thumb", attrs: { src: thumb, alt: "Image preview", "data-testid": "paste-thumb" } });
      thumbs.set(s.pasteId, img);
      body.append(img);
      if (s.secret === true) later(() => {
        thumbs.delete(s.pasteId);
        renderList();
      }, REVEAL_MS);
    } finally {
      drawing.delete(s.pasteId);
    }
  }

  // --- settings (§9) ------------------------------------------------------------------------------

  const settingsBox = el("section", { class: "p-paste-settings", attrs: { "aria-label": "Paste settings", "data-testid": "paste-settings" } });

  function renderSettings(): void {
    if (mode === "paired") {
      replace(settingsBox, el("p", { class: "c-hint p-meta-line", text: "Notifications, auto-copy and clipboard sync for pastes are set in the desktop app." }));
      return;
    }
    const save = (next: PasteSettings): void => {
      void request({ type: "paste.setSettings", settings: next }).then((r) => {
        if (r.ok && isObj(r.result)) settings = parseSettings(r.result["settings"]);
        else if (!r.ok) status.error(r.error);
        renderSettings();
      });
    };
    const notes = check("paste-notifications", "Notify me of pastes from my other devices", settings.notifications, (v) => {
      if (!v) return save({ ...settings, notifications: false });
      // The `notifications` permission is optional: asked for now, from this click (§5.2, opt-in).
      void pastePlatform.requestNotifications().then((granted) => {
        if (granted) save({ ...settings, notifications: true });
        else {
          status.say("Notifications weren't allowed.", true);
          renderSettings();
        }
      });
    });
    const auto = check("paste-autocopy", "Copy text from my other devices automatically", settings.autoCopy, (v) => save({ ...settings, autoCopy: v }));
    const cap = view?.maxLifetimeS;
    const life = select("paste-default-lifetime", lifetimeOptions(cap), clampLifetime(settings.defaultLifetime, cap), (v) => save({ ...settings, defaultLifetime: v }));
    replace(
      settingsBox,
      el("p", { class: "p-sec-t", text: "Settings on this browser" }),
      notes.node,
      el("p", { class: "c-hint p-paste-help", text: "Notifications say only who sent a paste and what kind it is, never what is in it." }),
      auto.node,
      el("p", { class: "c-hint p-paste-help", text: "While the vault is unlocked, a text paste sent to this browser goes straight to the clipboard (one-time pastes only when sent to this browser). Secret ones are cleared after 30 seconds." }),
      el("label", { class: "p-paste-check" }, el("span", { text: "Default lifetime" }), life),
    );
  }

  const node = el(
    "div",
    { class: "p-paste", attrs: { "data-testid": "paste-view", "data-mode": mode } },
    composerBox,
    banner,
    listBox,
    status.el,
    settingsBox,
  );

  // The worker bumps `pv_paste_seq` whenever the list changed (a nudge, a poll, the desktop app's
  // `pastes_changed`): list again while open (§8.5, §8.6).
  let pending = false;
  platform.onStorageChanged("session", (key) => {
    if (key !== STORAGE.pasteSeq || disposed || pending) return;
    pending = true;
    later(() => {
      pending = false;
      void load();
    }, 250);
  });
  // Relative times and lifetimes move on.
  const tick = setInterval(() => {
    if (!disposed && !document.activeElement?.closest?.(".p-paste-acts select")) renderList();
  }, 30_000);

  void request({ type: "paste.settings" }).then((r) => {
    if (disposed) return;
    if (r.ok && isObj(r.result)) settings = parseSettings(r.result["settings"]);
    composer = newComposer(settings);
    applyCap();
  });
  renderSettings();
  void load(true);
  void request({ type: "paste.devices" }).then((r) => {
    const d = r.ok ? parseDevices(r.result) : null;
    if (disposed || !d) return;
    names = deviceNames(d.devices);
    for (const dev of targetChoices(d.devices, d.me)) target.append(el("option", { text: `To ${dev.name}`, attrs: { value: dev.deviceId } }));
    syncComposer();
    renderList();
  });

  return {
    node,
    focus: () => text.focus(),
    dispose: () => {
      disposed = true;
      clearInterval(tick);
      for (const t of timers) clearTimeout(t);
      timers.clear();
      // §6, §10: revealed texts and previews live only while the view is shown.
      revealed.clear();
      expanded.clear();
      thumbs.clear();
      status.dispose();
    },
  };
}
