// AP-D3 (data-model §21.2): the offscreen passkeyGet handler records the passkey's use best effort,
// after the answer and without delaying or failing it (src/offscreen/passkey-host.ts).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { CodeError } from "../../src/shared/port-rpc.js";
import { SIGN_IN_AND_FILL, UseRecorder, passkeyHandlers, recordUse, withRecordWait } from "../../src/offscreen/passkey-host.js";

const PARAMS = {
  optionsJson: '{"challenge":"AAAA"}',
  vaultId: "AQ",
  itemId: "Ag",
  credentialId: "Aw",
  frameUrl: "https://example.test/",
  topUrl: null,
  ancestors: [],
  mp: null,
};

function session(record: () => Promise<boolean>) {
  const calls: string[] = [];
  const s = {
    passkeyCreatePrepare: () => undefined,
    passkeyGet: () => {
      calls.push("get");
      return '{"id":"Aw"}';
    },
    passkeyRecordUse: () => {
      calls.push("record");
      return record();
    },
  };
  return { s, calls };
}

const tick = (): Promise<void> => new Promise((r) => setTimeout(r, 5));

describe("passkeyGet records the use (AP-D3)", () => {
  it("answers first, then records once", async () => {
    const { s, calls } = session(() => Promise.resolve(true));
    const h = passkeyHandlers(() => s);
    const r = await h["passkeyGet"]!(PARAMS);
    assert.deepEqual(r, { credentialJson: '{"id":"Aw"}' });
    assert.deepEqual(calls, ["get"], "not started in the response path");
    await tick();
    assert.deepEqual(calls, ["get", "record"]);
  });

  it("a rejected record never fails the sign-in", async () => {
    let unhandled = 0;
    const onUnhandled = (): void => {
      unhandled++;
    };
    process.on("unhandledRejection", onUnhandled);
    try {
      const { s, calls } = session(() => Promise.reject(new Error("transport")));
      const r = await passkeyHandlers(() => s)["passkeyGet"]!(PARAMS);
      assert.deepEqual(r, { credentialJson: '{"id":"Aw"}' });
      await tick();
      assert.deepEqual(calls, ["get", "record"]);
      assert.equal(unhandled, 0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
    }
  });

  it("a record that never settles doesn't delay the answer", async () => {
    const { s } = session(() => new Promise<boolean>(() => undefined));
    const r = await passkeyHandlers(() => s)["passkeyGet"]!(PARAMS);
    assert.deepEqual(r, { credentialJson: '{"id":"Aw"}' });
  });

  it("a throwing record or a binding without it is ignored", () => {
    const later = (f: () => void): void => f();
    assert.doesNotThrow(() =>
      recordUse(
        {
          passkeyRecordUse: () => {
            throw new Error("busy");
          },
        },
        later,
      ),
    );
    assert.doesNotThrow(() => recordUse({}, later));
  });

  it("a failed passkeyGet records nothing", async () => {
    const calls: string[] = [];
    const s = {
      passkeyCreatePrepare: () => undefined,
      passkeyGet: () => {
        throw new Error("rp_mismatch");
      },
      passkeyRecordUse: () => {
        calls.push("record");
        return Promise.resolve(true);
      },
    };
    await assert.rejects(Promise.resolve().then(() => passkeyHandlers(() => s)["passkeyGet"]!(PARAMS)));
    await tick();
    assert.deepEqual(calls, []);
  });
});

describe("calls while a passkey use is being recorded (final review L1)", () => {
  /** A session whose record holds it (`busy` for any other call, as the one-call WASM session). */
  function held() {
    let release: (v: boolean) => void = () => undefined;
    let recording = false;
    const calls: string[] = [];
    const busy = (): void => {
      if (recording) throw new CodeError("busy");
    };
    const s = {
      passkeyCreatePrepare: () => undefined,
      passkeyGet: () => {
        busy();
        calls.push("get");
        return '{"id":"Aw"}';
      },
      passkeyRecordUse: () => {
        busy();
        recording = true;
        calls.push("record");
        return new Promise<boolean>((r) => {
          release = (v) => {
            recording = false;
            r(v);
          };
        });
      },
    };
    return { s, calls, release: (v: boolean) => release(v), isRecording: () => recording };
  }

  it("passkeyGet and a fill wait for the record instead of failing busy", async () => {
    const { s, calls, release, isRecording } = held();
    const recorder = new UseRecorder();
    const handlers: Record<string, (p: unknown) => Promise<unknown>> = {
      ...passkeyHandlers(() => s, recorder),
      fillValues: async () => {
        if (isRecording()) throw new CodeError("busy");
        calls.push("fill");
        return { username: "alex" };
      },
    };
    withRecordWait(handlers, recorder, []);
    assert.deepEqual(await handlers["passkeyGet"]!(PARAMS), { credentialJson: '{"id":"Aw"}' });
    await tick();
    assert.ok(isRecording() && recorder.busy, "the record holds the session");
    const get = handlers["passkeyGet"]!(PARAMS);
    const fill = handlers["fillValues"]!({});
    await tick();
    assert.deepEqual(calls, ["get", "record"], "both wait");
    release(true);
    assert.deepEqual(await get, { credentialJson: '{"id":"Aw"}' });
    assert.deepEqual(await fill, { username: "alex" });
    assert.deepEqual(calls.slice(0, 2), ["get", "record"]);
    assert.ok(calls.includes("fill"));
    assert.equal(recorder.busy, false);
  });

  it("sign-in and fill calls wait longer than the others; a record past the wait answers busy", async () => {
    assert.ok(SIGN_IN_AND_FILL.includes("passkeyGet") && SIGN_IN_AND_FILL.includes("fillValues"));
    const { s, release } = held();
    const recorder = new UseRecorder();
    const handlers: Record<string, (p: unknown) => Promise<unknown>> = {
      ...passkeyHandlers(() => s, recorder),
      sync: async () => "synced",
      fillValues: async () => "filled",
    };
    withRecordWait(handlers, recorder, [], 20, 200);
    await handlers["passkeyGet"]!(PARAMS);
    await tick();
    // A non-sign-in call gives up after the short wait.
    await assert.rejects(handlers["sync"]!({}), (e: unknown) => e instanceof Error && e.message === "busy");
    // A fill still waits: the record ends within the long wait.
    const fill = handlers["fillValues"]!({});
    setTimeout(() => release(false), 60);
    assert.equal(await fill, "filled");
  });

  it("a rejected record ends the wait too", async () => {
    const recorder = new UseRecorder();
    recorder.record({ passkeyRecordUse: () => Promise.reject(new Error("transport")) });
    await tick();
    assert.equal(await recorder.settled(1_000), true);
    assert.equal(recorder.busy, false);
  });
});
