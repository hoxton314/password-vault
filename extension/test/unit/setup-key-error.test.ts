// The setup tab's security-key error text (api.md §4.5 Extension row, §17): there is no web fallback
// for an `extension` device, so a refused RP-ID claim points to the desktop app instead.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { securityKeyErrorText } from "../../src/shared/dom.js";

describe("securityKeyErrorText", () => {
  it("a refused RP-ID claim (SecurityError) points to the desktop app, not a web page", () => {
    const t = securityKeyErrorText("SecurityError");
    assert.match(t, /Set up from the desktop app, or pair with it\./);
    assert.doesNotMatch(t, /vault\.example\.com|ceremony|web/i);
  });

  it("anything else can be tried again", () => {
    for (const name of ["NotAllowedError", "AbortError", "InvalidStateError", undefined]) {
      assert.equal(securityKeyErrorText(name), "The security key step was cancelled or failed. Try again.");
    }
  });
});
