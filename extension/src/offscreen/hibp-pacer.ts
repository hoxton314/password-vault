// Standalone HIBP pacing (PHASE6-IPC §2, §5, §6.5; handoff "Extension": "the background script calls
// `hibpCheckStep()` after unlock and then again after `next_after_ms`; nothing else paces it"). Runs in
// the offscreen document, next to the session: an offscreen timer, not chrome.alarms (MV3 alarms are
// too coarse for the 3 s gap). One step at a time; stopped on lock and when the session ends. Paired
// mode has no session here, so nothing runs (the daemon paces its own check).
//
// Never logs anything; the steps' results are counts only and stay here.
//
// Pure apart from the injected step and timers, so the unit tests drive it with a fake clock.

import { CodeError } from "../shared/port-rpc.js";
import { isInt, isObj } from "../shared/validate.js";

/** After a non-retryable error (the WASM starts a new check on the next call after 1 min). */
export const HIBP_ERROR_BACKOFF_MS = 60_000;
/** The shortest wait between steps, whatever a step answers (the WASM's own floor is 3 s). */
export const HIBP_MIN_WAIT_MS = 1_000;
/**
 * How long an offscreen handler waits for an HIBP step in flight before it gives up with `busy`
 * (P6E-7, lead item: handlers never hang on a stuck request; the transport's 30 s cap isn't enough).
 */
export const HIBP_WAIT_MS = 5_000;
/** setTimeout's limit (≈ 24.8 days); the idle answer (time to the 24 h re-check) is far below it. */
const MAX_TIMER_MS = 2 ** 31 - 1;

export interface HibpStep {
  readonly done: number;
  readonly total: number;
  readonly next_after_ms: number;
}

/** `{done, total, next_after_ms}`, or null. */
export function parseHibpStep(s: unknown): HibpStep | null {
  if (typeof s !== "string") return null;
  let v: unknown;
  try {
    v = JSON.parse(s);
  } catch {
    return null;
  }
  if (!isObj(v) || !isInt(v["done"], 0, 2 ** 31) || !isInt(v["total"], 0, 2 ** 31) || !isInt(v["next_after_ms"], 0, Number.MAX_SAFE_INTEGER)) return null;
  return { done: v["done"], total: v["total"], next_after_ms: v["next_after_ms"] };
}

export interface HibpPacerDeps {
  readonly setTimer: (fn: () => void, ms: number) => unknown;
  readonly clearTimer: (t: unknown) => void;
}

/** The wait before the next step after `r` (a step's JSON, or an error). */
export function nextWait(r: { ok: true; json: string } | { ok: false }): number {
  if (!r.ok) return HIBP_ERROR_BACKOFF_MS;
  const st = parseHibpStep(r.json);
  if (!st) return HIBP_ERROR_BACKOFF_MS;
  return Math.min(MAX_TIMER_MS, Math.max(HIBP_MIN_WAIT_MS, st.next_after_ms));
}

export class HibpPacer {
  /** Bumped by start/stop: a step or timer of an older run does nothing. */
  private run = 0;
  private timer: unknown = null;
  private inflight: Promise<void> | null = null;
  private lastStep: HibpStep | null = null;
  private steps = 0;

  constructor(private readonly d: HibpPacerDeps) {}

  /** Starts pacing `step` (a session's `hibpCheckStep`): the first step at once. */
  start(step: () => Promise<string>): void {
    this.stop();
    const run = ++this.run;
    this.schedule(run, step, 0);
  }

  /** Stops: no further step; a step in flight finishes but schedules nothing. */
  stop(): void {
    this.run++;
    if (this.timer !== null) this.d.clearTimer(this.timer);
    this.timer = null;
    this.lastStep = null;
  }

  get running(): boolean {
    return this.timer !== null || this.inflight !== null;
  }

  /** Counts only (done/total of the last step, how many steps ran): for tests and a status line. */
  get progress(): { readonly done: number; readonly total: number; readonly steps: number } | null {
    return this.lastStep ? { done: this.lastStep.done, total: this.lastStep.total, steps: this.steps } : null;
  }

  /**
   * Resolves true once no step is in flight, or false after `maxMs` with one still running. The WASM
   * session answers a synchronous call made during an async one with `busy`, so the offscreen
   * handlers wait for a step first (`withHibpWait`), but never longer than `maxMs`.
   */
  async settled(maxMs = HIBP_WAIT_MS): Promise<boolean> {
    if (!this.inflight) return true;
    let timer: unknown = null;
    const late = new Promise<false>((r) => {
      timer = this.d.setTimer(() => r(false), maxMs);
    });
    try {
      while (this.inflight) {
        const done = await Promise.race([this.inflight.then(() => true as const), late]);
        if (!done) return false;
      }
      return true;
    } finally {
      this.d.clearTimer(timer);
    }
  }

  private schedule(run: number, step: () => Promise<string>, ms: number): void {
    this.timer = this.d.setTimer(() => {
      this.timer = null;
      if (run !== this.run) return;
      this.inflight = this.once(run, step).finally(() => {
        this.inflight = null;
      });
    }, ms);
  }

  private async once(run: number, step: () => Promise<string>): Promise<void> {
    let r: { ok: true; json: string } | { ok: false; code: string };
    try {
      r = { ok: true, json: await step() };
    } catch (e) {
      r = { ok: false, code: e instanceof Error ? e.message : "" };
    }
    if (run !== this.run) return;
    // The session went (lock, wipe): nothing more to pace.
    if (!r.ok && r.code === "locked") {
      this.stop();
      return;
    }
    this.steps++;
    if (r.ok) this.lastStep = parseHibpStep(r.json) ?? this.lastStep;
    this.schedule(run, step, nextWait(r));
  }
}

export type Handler = (p: unknown) => Promise<unknown>;

/**
 * Wraps the offscreen handlers (offscreen/index.ts): each one but `exempt` (the lock path, the
 * clipboard clear, the paired flag) first waits for an HIBP step in flight, at most `maxMs`, then
 * fails with `busy` instead of hanging. The exempt ones never wait: a lock drops the keys at once.
 */
export function withHibpWait(handlers: Record<string, Handler>, hibp: Pick<HibpPacer, "settled">, exempt: readonly string[], maxMs = HIBP_WAIT_MS): void {
  for (const [name, h] of Object.entries(handlers)) {
    if (exempt.includes(name)) continue;
    handlers[name] = async (p) => {
      if (!(await hibp.settled(maxMs))) throw new CodeError("busy");
      return h(p);
    };
  }
}
