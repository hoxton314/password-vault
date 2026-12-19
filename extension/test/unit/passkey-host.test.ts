// AP-D3 (data-model §21.2): the offscreen passkeyGet handler records the passkey's use best effort,
// after the answer and without delaying or failing it (src/offscreen/passkey-host.ts).

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { passkeyHandlers, recordUse } from "../../src/offscreen/passkey-host.js";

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
