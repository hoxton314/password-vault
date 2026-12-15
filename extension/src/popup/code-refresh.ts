// The quick view's one-time code refresh (lead decision 4; review DV3-2). Shows the code, counts the
// seconds down, fetches the next code when the period wraps. A failed fetch (locked meanwhile, desktop
// app gone, any error) hides the shown code at once and stops the loop; one retry on the next tick, then
// nothing until the popup is opened again (in paired mode each fetch is a daemon request, and a locked
// daemon would otherwise get one per second). Timers are injected so the unit tests can drive it.

export interface CodeResult {
  readonly code: string;
  readonly remaining_s: number;
}

export interface CodeView {
  /** A fresh code with `left` seconds to go. */
  shown(code: string, left: number): void;
  /** One second later. */
  tick(left: number): void;
  /** The code is hidden; nothing secret stays on screen. */
  unavailable(): void;
}

export interface Timers {
  setInterval(f: () => void, ms: number): unknown;
  clearInterval(h: unknown): void;
  setTimeout(f: () => void, ms: number): unknown;
  clearTimeout(h: unknown): void;
}

const realTimers: Timers = {
  setInterval: (f, ms) => setInterval(f, ms),
  clearInterval: (h) => clearInterval(h as ReturnType<typeof setInterval>),
  setTimeout: (f, ms) => setTimeout(f, ms),
  clearTimeout: (h) => clearTimeout(h as ReturnType<typeof setTimeout>),
};

export class CodeRefresher {
  private left = 0;
  private failures = 0;
  private pending = false;
  private disposed = false;
  private interval: unknown = null;
  private retry: unknown = null;

  /** `fetch` resolves to the code, or null when there is none (any error). */
  constructor(
    private readonly fetch: () => Promise<CodeResult | null>,
    private readonly view: CodeView,
    private readonly timers: Timers = realTimers,
  ) {}

  start(): void {
    this.load();
  }

  dispose(): void {
    this.disposed = true;
    this.stop();
    if (this.retry !== null) this.timers.clearTimeout(this.retry);
    this.retry = null;
  }

  private stop(): void {
    if (this.interval !== null) this.timers.clearInterval(this.interval);
    this.interval = null;
  }

  private load(): void {
    if (this.pending || this.disposed) return;
    this.pending = true;
    this.fetch()
      .catch(() => null)
      .then((r) => {
        this.pending = false;
        if (this.disposed) return;
        if (r === null) {
          this.fail();
          return;
        }
        this.failures = 0;
        this.left = r.remaining_s;
        this.view.shown(r.code, this.left);
        if (this.interval === null) this.interval = this.timers.setInterval(() => this.second(), 1_000);
      });
  }

  private second(): void {
    this.left -= 1;
    if (this.left <= 0) {
      this.left = 0;
      this.load();
    }
    this.view.tick(this.left);
  }

  private fail(): void {
    this.stop();
    this.left = 0;
    this.view.unavailable();
    this.failures += 1;
    if (this.failures === 1 && this.retry === null) {
      this.retry = this.timers.setTimeout(() => {
        this.retry = null;
        this.load();
      }, 1_000);
    }
  }
}
