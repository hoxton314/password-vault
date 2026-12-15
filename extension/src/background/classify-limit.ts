// Limits on the page-driven `content.classify` relay (docs/spec/form-fill.md §2; review F1-4): one
// request in flight per document, and at most BUDGET requests per tab in WINDOW_MS. Over a limit the
// request answers `busy` and the frame keeps its cached answers (or the fallback). Pure, no timers.

import { CodeError } from "../shared/port-rpc.js";

export const BUDGET = 20;
export const WINDOW_MS = 10_000;

export class ClassifyLimiter {
  private readonly inflight = new Set<string>();
  private readonly recent = new Map<number, number[]>();

  constructor(private readonly now: () => number) {}

  async run<T>(documentId: string, tabId: number, f: () => Promise<T>): Promise<T> {
    if (this.inflight.has(documentId)) throw new CodeError("busy");
    const t = this.now();
    const times = (this.recent.get(tabId) ?? []).filter((x) => t - x < WINDOW_MS);
    if (times.length >= BUDGET) {
      this.recent.set(tabId, times);
      throw new CodeError("busy");
    }
    times.push(t);
    this.recent.set(tabId, times);
    if (this.recent.size > 1_000) this.recent.clear(); // closed tabs: forget, never grow without bound
    this.inflight.add(documentId);
    try {
      return await f();
    } finally {
      this.inflight.delete(documentId);
    }
  }
}
