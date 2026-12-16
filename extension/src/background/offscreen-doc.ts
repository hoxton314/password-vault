// The offscreen document's existence, as the worker sees it (crypto §11: the session keys live only
// in that document's WASM instance; if it dies, the keys are gone and the session locks).
//
// Two things make a plain `hasOffscreenDocument()` unreliable as "is the document gone?":
// - a document being created isn't listed by `runtime.getContexts` until it has loaded, which on a
//   busy machine takes longer than the one-second grace after a port disconnect;
// - creation and closing ran unordered, so a close for one caller could overtake another's create.
// So every create, close and "does one exist?" goes through one queue here: `exists()` answers only
// after the create or close in flight has finished.

export interface OffscreenDocPlatform {
  readonly has: () => Promise<boolean>;
  readonly create: () => Promise<void>;
  readonly close: () => Promise<void>;
}

export class OffscreenDoc {
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly p: OffscreenDocPlatform) {}

  private run<T>(fn: () => Promise<T>): Promise<T> {
    const r = this.queue.then(fn, fn);
    this.queue = r.catch(() => undefined);
    return r;
  }

  /** Creates the document unless one exists. */
  ensure(): Promise<void> {
    return this.run(async () => {
      if (!(await this.p.has())) await this.p.create();
    });
  }

  close(): Promise<void> {
    return this.run(() => this.p.close());
  }

  /** Whether a document exists once the create or close in flight (if any) is done. */
  exists(): Promise<boolean> {
    return this.run(() => this.p.has());
  }
}

export interface GoneCheck {
  /** Unlocked or unlocking: a session whose keys are in the document. */
  readonly sessionLive: () => boolean;
  readonly doc: OffscreenDoc;
  /** Runs `fn` after the operation in progress (unlock, lock, …), as the worker's `serial`. */
  readonly serial: (fn: () => Promise<void>) => Promise<void>;
  readonly lock: () => Promise<void>;
}

/**
 * After an offscreen port disconnects (and the grace for a reconnect has passed): locks with
 * `offscreen_gone` only if, at the time it is looked at, the session is live and no document exists.
 * Looked at after the operation in progress (an unlock that is creating a new document) and after
 * the document create or close in flight, so the disconnect of an old document's port can't lock a
 * session that has a live document; a real loss still locks.
 */
export async function lockIfOffscreenGone(c: GoneCheck): Promise<boolean> {
  let locked = false;
  await c.serial(async () => {
    if (!c.sessionLive()) return;
    if (await c.doc.exists()) return;
    await c.lock();
    locked = true;
  });
  return locked;
}
