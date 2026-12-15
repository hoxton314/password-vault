// Fakes for the D72 paste tests: a clock with timers, a WebSocket, and the paste methods of a
// `VaultSession` over an in-memory list (the real ones are pvault-wasm's, tested natively and e2e).
// Synthetic data only.

import type { SocketLike } from "../../src/offscreen/paste-socket.js";
import type { PasteSession } from "../../src/offscreen/paste-host.js";
import type { IsLive } from "../../src/shared/paste.js";

/** Where a FakeClock starts; a fake paste is made at this moment unless the test says otherwise. */
export const T0 = 1_000_000;

/**
 * A stand-in for the WASM `pasteIsLive` in the unit tests (the module isn't loaded here). The rule
 * itself is the core's and is tested there (`pvault-core` `live_arrival_rule`, `pvault-wasm`
 * `paste_is_live_binding`; the e2e suite runs the real one); this double follows it so that the tests
 * can be written as cases (withheld, replayed, too old), and records what the service asked.
 */
export function fakeIsLive(calls: Array<Parameters<IsLive>> = []): IsLive {
  return (viaNudge, seenBefore, clientCreatedAt, unlockStartedAt, now) => {
    calls.push([viaNudge, seenBefore, clientCreatedAt, unlockStartedAt, now]);
    if (![clientCreatedAt, unlockStartedAt, now].every((x) => Number.isFinite(x) && x >= 0)) return false;
    return viaNudge && !seenBefore && clientCreatedAt >= unlockStartedAt - 30_000 && clientCreatedAt >= now - 120_000 && clientCreatedAt <= now + 30_000;
  };
}

export class FakeClock {
  now = T0;
  private seq = 0;
  readonly timers = new Map<number, { at: number; fn: () => void }>();
  setTimer = (fn: () => void, ms: number): unknown => {
    const id = ++this.seq;
    this.timers.set(id, { at: this.now + ms, fn });
    return id;
  };
  clearTimer = (t: unknown): void => {
    this.timers.delete(t as number);
  };
  /** The delays of the pending timers, ascending. */
  pending(): number[] {
    return [...this.timers.values()].map((t) => t.at - this.now).sort((a, b) => a - b);
  }
  /** Advances to the next timer and runs it, then lets promises settle; the time waited. */
  async next(): Promise<number> {
    const [id, t] = [...this.timers].sort((a, b) => a[1].at - b[1].at)[0] ?? [];
    if (id === undefined || !t) throw new Error("no timer");
    this.timers.delete(id);
    const waited = t.at - this.now;
    this.now = t.at;
    t.fn();
    await settle();
    return waited;
  }
  /** Runs every timer due within `ms`, in order. */
  async advance(ms: number): Promise<void> {
    const until = this.now + ms;
    for (;;) {
      const first = [...this.timers].sort((a, b) => a[1].at - b[1].at)[0];
      if (!first || first[1].at > until) break;
      await this.next();
    }
    this.now = until;
  }
}

export async function settle(): Promise<void> {
  for (let i = 0; i < 20; i++) await new Promise((r) => setImmediate(r));
}

export class FakeSocket implements SocketLike {
  readonly sent: string[] = [];
  closedWith: number | null = null;
  private openFns: Array<() => void> = [];
  private msgFns: Array<(d: unknown) => void> = [];
  private closeFns: Array<(c: number) => void> = [];
  constructor(readonly url: string) {}
  send(data: string): void {
    this.sent.push(data);
  }
  close(code?: number): void {
    this.closedWith = code ?? 1000;
  }
  onOpen(fn: () => void): void {
    this.openFns.push(fn);
  }
  onMessage(fn: (d: unknown) => void): void {
    this.msgFns.push(fn);
  }
  onClose(fn: (c: number) => void): void {
    this.closeFns.push(fn);
  }
  /** The server side. */
  opened(): void {
    for (const f of this.openFns) f();
  }
  receive(frame: unknown): void {
    for (const f of this.msgFns) f(typeof frame === "string" ? frame : JSON.stringify(frame));
  }
  closed(code: number): void {
    for (const f of this.closeFns) f(code);
  }
}

export interface FakePaste {
  id: string;
  text: string;
  secret: boolean;
  oneTime: boolean;
  taken: boolean;
  fromThisDevice: boolean;
  target: "all" | "me" | "other";
  createdAt: number;
  /** The sender's clock (`client_created_at`); `null` = a summary without the field. */
  clientCreatedAt: number | null;
  kind: "text" | "image" | "file";
  bytes: Uint8Array | null;
  pinned: boolean;
  opened: boolean;
}

/** One synthetic paste (a b64url-looking id). */
export function paste(n: number, p: Partial<FakePaste> = {}): FakePaste {
  return {
    id: `paste${String(n).padStart(17, "A")}`,
    text: `text ${n}`,
    secret: false,
    oneTime: false,
    taken: false,
    fromThisDevice: false,
    target: "all",
    createdAt: 1_000 + n,
    clientCreatedAt: T0,
    kind: "text",
    bytes: null,
    pinned: false,
    opened: true,
    ...p,
  };
}

export const ME = "bWVtZW1lbWVtZW1lbWVtZQ";
const OTHER = "b3RoZXJvdGhlcm90aGVyMQ";

export function summaryJson(p: FakePaste): Record<string, unknown> {
  const opened = p.opened || p.taken || !p.oneTime;
  return {
    paste_id: p.id,
    sender_device_id: p.fromThisDevice ? ME : OTHER,
    sender_name: null,
    from_this_device: p.fromThisDevice,
    target_device_id: p.target === "all" ? null : p.target === "me" ? ME : OTHER,
    target_name: null,
    to_this_device: p.target === "me",
    created_at: p.createdAt,
    ...(p.clientCreatedAt === null ? {} : { client_created_at: p.clientCreatedAt }),
    expires_at: null,
    pinned: p.pinned,
    one_time: p.oneTime,
    taken: p.taken,
    state: opened ? "opened" : "not_opened",
    unreadable: null,
    secret: opened ? p.secret : null,
    kind: opened ? p.kind : null,
    size: opened ? (p.bytes?.length ?? p.text.length) : null,
    title: null,
    file_name: p.kind === "text" ? null : "../shot.png",
    mime: p.kind === "image" ? "image/png" : null,
    preview: opened && !p.secret && p.kind === "text" ? p.text.slice(0, 200) : null,
    preview_truncated: false,
    page_url: null,
    link: false,
    source: null,
    has_file: p.kind !== "text",
  };
}

export interface FakePasteLog {
  calls: string[];
  /** Draft JSONs and content handed to preparePaste (copies, the originals are wiped). */
  drafts: Array<{ draft: string; content: string }>;
  contentWiped: boolean[];
}

/** A paste-capable session over `list`. `root`: what `pasteRootStatus` answers (or the error code). */
export function fakePasteSession(
  list: FakePaste[],
  o: {
    root?: "missing" | "ready" | "needs_reset" | "paste_root_rollback" | "transport";
    failList?: () => string | null;
    uploadFails?: string;
    /** Every listPastes waits for this (overlap tests). */
    listGate?: () => Promise<void>;
    /** The server's paste lifetime cap (D90); absent = none. */
    maxLifetimeS?: number;
  } = {},
): { session: PasteSession; log: FakePasteLog } {
  const log: FakePasteLog = { calls: [], drafts: [], contentWiped: [] };
  const downloads = new Map<string, Uint8Array>();
  let seq = 1;
  const find = (id: string): FakePaste => {
    const p = list.find((x) => x.id === id);
    if (!p) throw new Error("paste_unknown");
    return p;
  };
  const session: PasteSession = {
    ensureFresh: async () => {
      log.calls.push("ensureFresh");
    },
    deviceState: () => new Uint8Array([7, 7]),
    pasteRootStatus: async () => {
      log.calls.push("pasteRootStatus");
      const r = o.root ?? "ready";
      if (r === "paste_root_rollback" || r === "transport") throw new Error(r);
      return JSON.stringify({ state: r, paste_root_epoch: r === "missing" ? null : 1, user_key_epoch: r === "missing" ? null : 1 });
    },
    ensurePasteRoot: async () => {
      log.calls.push("ensurePasteRoot");
      return 1;
    },
    resetPasteRoot: async () => {
      log.calls.push("resetPasteRoot");
      list.splice(0);
      return 2;
    },
    pasteMaxFileBytes: async () => 1_000,
    pasteMaxLifetimeS: async () => o.maxLifetimeS ?? null,
    pasteDevices: async () => {
      log.calls.push("pasteDevices");
      return JSON.stringify({ device_id: ME, devices: [{ device_id: ME, name: "Edge", platform: "extension" }, { device_id: OTHER, name: "Laptop", platform: "linux" }] });
    },
    preparePaste: (draft, content) => {
      log.calls.push("preparePaste");
      log.drafts.push({ draft, content: new TextDecoder().decode(content) });
      content.fill(0);
      const d = JSON.parse(draft) as { secret: boolean; once: boolean; file: unknown };
      const auto = !d.file && log.drafts.at(-1)!.content === "synthetic-vault-pw";
      const p = paste(100 + log.drafts.length, { fromThisDevice: true, secret: d.secret || auto, oneTime: d.once || auto, text: log.drafts.at(-1)!.content });
      list.push(p);
      return JSON.stringify({ paste_id: p.id, auto_secret: auto, one_time: p.oneTime, lifetime_ms: 600000 });
    },
    uploadPaste: async (id) => {
      log.calls.push(`uploadPaste`);
      if (o.uploadFails) throw new Error(o.uploadFails);
      seq++;
      return JSON.stringify(summaryJson(find(id)));
    },
    dropPreparedPaste: (id) => {
      log.calls.push("dropPreparedPaste");
      const i = list.findIndex((x) => x.id === id);
      if (i >= 0) list.splice(i, 1);
      return true;
    },
    listPastes: async () => {
      log.calls.push("listPastes");
      const snapshot = list.map(summaryJson);
      const at = seq;
      if (o.listGate) await o.listGate();
      const f0 = o.failList?.();
      if (f0) throw new Error(f0);
      // What the server had when the list was asked for.
      if (o.listGate) return JSON.stringify({ seq: at, device_id: ME, entries: snapshot });
      const f = o.failList?.();
      if (f) throw new Error(f);
      return JSON.stringify({ seq, device_id: ME, entries: list.map(summaryJson) });
    },
    pasteSeq: () => seq,
    pasteText: async (id, reveal) => {
      log.calls.push(`pasteText:${reveal}`);
      const p = find(id);
      if (p.oneTime && !p.taken) throw new Error("paste_one_time");
      if (p.secret && !reveal) throw new Error("reveal_required");
      if (p.kind !== "text") throw new Error("paste_not_text");
      return JSON.stringify({ paste_id: id, text: p.text, secret: p.secret });
    },
    takePaste: async (id) => {
      log.calls.push("takePaste");
      const p = find(id);
      p.taken = true;
      p.opened = true;
      seq++;
      return JSON.stringify(summaryJson(p));
    },
    uploadPasteStep: async (id) => {
      log.calls.push("uploadPasteStep");
      if (o.uploadFails) throw new Error(o.uploadFails);
      seq++;
      return JSON.stringify({ done: true, paste: summaryJson(find(id)) });
    },
    pasteFileStep: async (id, reveal) => {
      log.calls.push(`pasteFileStep:${reveal}`);
      const p = find(id);
      if (p.secret && !reveal) throw new Error("reveal_required");
      if (!p.bytes) throw new Error("paste_not_file");
      downloads.set(id, p.bytes.slice());
      return JSON.stringify({ done: true, received: p.bytes.length, total: p.bytes.length });
    },
    pasteFileTake: (id) => {
      const b = downloads.get(id);
      downloads.delete(id);
      if (!b) throw new Error("unknown_paste");
      return b;
    },
    dropPasteFile: (id) => downloads.delete(id),
    pasteFile: async (id, reveal) => {
      log.calls.push(`pasteFile:${reveal}`);
      const p = find(id);
      if (p.secret && !reveal) throw new Error("reveal_required");
      if (!p.bytes) throw new Error("paste_not_file");
      return p.bytes.slice();
    },
    setPastePinned: async (id, pinned) => {
      log.calls.push(`setPastePinned:${pinned}`);
      const p = find(id);
      p.pinned = pinned;
      seq++;
      return JSON.stringify(summaryJson(p));
    },
    setPasteExpiry: async (id, ms) => {
      log.calls.push(`setPasteExpiry:${ms}`);
      seq++;
      return JSON.stringify(summaryJson(find(id)));
    },
    deletePaste: async (id) => {
      log.calls.push("deletePaste");
      const i = list.findIndex((x) => x.id === id);
      if (i >= 0) list.splice(i, 1);
      seq++;
    },
    pasteWsAuthMessage: () => JSON.stringify({ t: "auth", token: "pvs1synthetic" }),
  };
  return { session, log };
}

/** A new paste "arrives" on the server: bumps nothing by itself (the socket nudge does). */
export function arrive(list: FakePaste[], p: FakePaste): void {
  list.push(p);
}
