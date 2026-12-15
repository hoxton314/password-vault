// D72 `{"t":"vault"}` (paste.md §3) in the service worker: the standalone vault's normal sync when
// another session committed. Review fixes H2 and M1:
//
// - It runs **outside** the worker's one-operation chain (`serial`), so a lock never queues behind a
//   sync that hangs; the lock aborts the sync's requests itself (offscreen `abortRequests`).
// - The device state is persisted only if the vault is still the same unlock (`generation` unchanged).
// - A failed sync locks and alerts only for the verification class (rollback, fork, a signature or
//   manifest that doesn't verify); a gone session locks without an alert; anything else (network,
//   5xx, protocol) is left for the next nudge or unlock.
//
// Pure apart from the injected calls, so the unit tests drive it.

export type NudgeResult = { readonly ok: true; readonly deviceState: unknown } | { readonly ok: false; readonly code: string; readonly failure: string };

export interface VaultNudgeDeps {
  /** Standalone and unlocked. */
  readonly active: () => boolean;
  /** Bumped by every lock (and unlock): a sync of an older unlock never writes. */
  readonly generation: () => number;
  /** The offscreen document's `nudgeSync`. */
  readonly sync: () => Promise<NudgeResult>;
  /**
   * Each consequence gets the generation the sync started under and must do nothing unless it is
   * still current when it runs (a lock in the worker's chain may wait behind a later lock + unlock).
   */
  readonly persist: (deviceState: unknown, gen: number) => Promise<void>;
  readonly alert: (code: string, gen: number) => Promise<void>;
  /** Locks through the worker's chain (`serial`), re-checking `gen` there. */
  readonly lock: (gen: number) => Promise<void>;
}

/**
 * A lock for an event of one unlock (a socket's `4403`, a nudge sync's failure): the generation is
 * taken when the event arrives and checked again inside the worker's chain, so an event of an older
 * unlock never locks a newer one.
 */
export function lockIfCurrent(o: {
  readonly generation: () => number;
  readonly serial: <T>(fn: () => Promise<T>) => Promise<T>;
  readonly active: () => boolean;
  readonly lock: () => Promise<void>;
}): (gen?: number) => Promise<void> {
  return (gen = o.generation()) =>
    o.serial(async () => {
      if (gen === o.generation() && o.active()) await o.lock();
    });
}

export class VaultNudge {
  private running: Promise<void> | null = null;
  private again = false;

  constructor(private readonly d: VaultNudgeDeps) {}

  /** A nudge: one sync at a time; a nudge meanwhile runs one more after it. */
  nudge(): Promise<void> {
    if (!this.d.active()) return Promise.resolve();
    if (this.running) {
      this.again = true;
      return this.running;
    }
    this.running = this.once().finally(() => {
      this.running = null;
      if (this.again) {
        this.again = false;
        void this.nudge();
      }
    });
    return this.running;
  }

  private async once(): Promise<void> {
    const gen = this.d.generation();
    let r: NudgeResult;
    try {
      r = await this.d.sync();
    } catch {
      // The document went away or the call timed out (a lock aborted it): nothing to do.
      return;
    }
    // Every consequence only for the unlock the sync started under (a failure of an older
    // session's sync after a new unlock does nothing).
    if (gen !== this.d.generation() || !this.d.active()) return;
    if (r.ok) {
      await this.d.persist(r.deviceState, gen);
      return;
    }
    if (r.failure === "verification") {
      await this.d.alert(r.code, gen);
      await this.d.lock(gen);
    } else if (r.failure === "session") {
      await this.d.lock(gen);
    }
  }
}
