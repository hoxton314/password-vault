// Design v3 popup (board 14 E-Popup): the pure parts: the header's status chip, the tab host, the
// keys (Alt+U/P/T, Alt+G), the copy countdown text, the one-time code grouping, the entropy line.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { bitsText } from "../../src/popup/generator.js";
import { clearInMsOf, copiedText } from "../../src/popup/copy-status.js";
import { copyShortcut, groupCode, isGenerateKey } from "../../src/popup/item.js";
import { linkText } from "../../src/popup/paired.js";
import { chipFor, tabHostOf } from "../../src/popup/status.js";
import type { StateView } from "../../src/shared/messages.js";

const base: StateView = {
  state: "unlocked",
  username: "owner",
  lockReason: null,
  alert: null,
  enrolling: false,
  nativeLock: "not_connected",
  reenrol: false,
  mode: "standalone",
  pairedLabel: null,
  desktopLink: null,
};
const key = (code: string, mods: Partial<Record<"altKey" | "ctrlKey" | "metaKey" | "shiftKey", boolean>> = {}) => ({
  altKey: false,
  ctrlKey: false,
  metaKey: false,
  shiftKey: false,
  code,
  ...mods,
});

describe("design v3 popup: status chip (shape + colour + word)", () => {
  it("maps every board state", () => {
    assert.deepEqual(chipFor({ ...base, state: "no_device" }, null), { text: "Not set up", tone: "idle" });
    assert.deepEqual(chipFor(base, null), { text: "Connected", tone: "ok" });
    assert.deepEqual(chipFor({ ...base, state: "locked" }, null), { text: "Locked", tone: "idle" });
    assert.deepEqual(chipFor({ ...base, state: "locked" }, "server"), { text: "Unreachable", tone: "dng" });
    assert.deepEqual(chipFor({ ...base, state: "locked", reenrol: true }, null), { text: "No session", tone: "att" });
    assert.deepEqual(chipFor({ ...base, state: "locked" }, "reenrol"), { text: "No session", tone: "att" });
    const p: StateView = { ...base, mode: "paired", desktopLink: "authenticated" };
    assert.deepEqual(chipFor(p, null), { text: "Connected", tone: "ok" });
    assert.deepEqual(chipFor({ ...p, state: "locked" }, null), { text: "Locked", tone: "idle" });
    assert.deepEqual(chipFor({ ...p, state: "locked", desktopLink: "not_running" }, null), { text: "No session", tone: "att" });
    assert.deepEqual(chipFor({ ...p, desktopLink: "offline" }, null), { text: "No session", tone: "att" });
    assert.deepEqual(chipFor(null, null), { text: "Unreachable", tone: "dng" });
  });

  it("the paired status line's link part", () => {
    assert.equal(linkText("authenticated"), "");
    assert.equal(linkText("not_running"), " · start the desktop app");
    assert.equal(linkText(null), " · not connected");
  });

  it("the header host: web pages only, with the port", () => {
    assert.equal(tabHostOf("https://git.example.com/login"), "git.example.com");
    assert.equal(tabHostOf("http://login.example.test:8443/x"), "login.example.test:8443");
    assert.equal(tabHostOf("chrome://extensions/"), null);
    assert.equal(tabHostOf(undefined), null);
    assert.equal(tabHostOf("not a url"), null);
  });
});

describe("design v3 popup: keys and texts", () => {
  it("Alt+U / Alt+P / Alt+T copy; other modifiers or keys don't", () => {
    assert.equal(copyShortcut(key("KeyU", { altKey: true })), "username");
    assert.equal(copyShortcut(key("KeyP", { altKey: true })), "password");
    assert.equal(copyShortcut(key("KeyT", { altKey: true })), "totp");
    assert.equal(copyShortcut(key("KeyP")), null);
    assert.equal(copyShortcut(key("KeyP", { altKey: true, ctrlKey: true })), null);
    assert.equal(copyShortcut(key("KeyP", { altKey: true, shiftKey: true })), null);
    assert.equal(copyShortcut(key("KeyX", { altKey: true })), null);
  });

  it("Alt+G opens the generator", () => {
    assert.equal(isGenerateKey(key("KeyG", { altKey: true })), true);
    assert.equal(isGenerateKey(key("KeyG")), false);
    assert.equal(isGenerateKey(key("KeyG", { altKey: true, metaKey: true })), false);
  });

  it("the copy countdown and the clear delay from the reply", () => {
    assert.equal(copiedText("Password", 26.2), "Password copied · clears in 27 s");
    assert.equal(copiedText("Username", -1), "Username copied · clears in 0 s");
    assert.equal(clearInMsOf({ clearInMs: 30_000 }), 30_000);
    assert.equal(clearInMsOf({ clearInMs: "x" }), 30_000);
    assert.equal(clearInMsOf(null), 30_000);
  });

  it("one-time codes in two halves; entropy from the binding", () => {
    assert.equal(groupCode("482913"), "482 913");
    assert.equal(groupCode("12345678"), "1234 5678");
    assert.equal(groupCode("12345"), "12345");
    assert.equal(bitsText(150.7), "≈ 150 bits");
    assert.equal(bitsText(undefined), "");
    assert.equal(bitsText(Number.NaN), "");
  });
});
