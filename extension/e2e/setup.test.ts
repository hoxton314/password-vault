// Design v3 board 14 E-Setup: every setup-tab state the board draws that maps to real behaviour renders
// (key text and roles, no pixel checks). Screenshots of each state at 1280 × 800 and at phone width go to
// $PVAULT_E2E_SHOTS (run.mjs sets it from PVAULT_SHOTS_ROOT in local.env; unset = none),
// for comparing with the board by eye. Security behaviour (code only after the reveal, nothing pinned
// before confirm, one wrong code 2 abandons, cool-down) is asserted in paired.test.ts; this file only
// checks that the restyle keeps the states and their texts.

import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { EXTENSION_ORIGIN } from "./support.js";
import { FRESH_DEVICE_CHECK } from "../src/shared/first-head.js";

const SHOTS = process.env["PVAULT_E2E_SHOTS"] ?? "";
const WARNING = "Type the code shown in the Password Vault window. If no window appeared, stop: something else is answering.";

/** Screenshots of the current state: board size (1280 × 800) and a phone width (390 × 844). */
async function shot(page: Page, name: string): Promise<void> {
  if (!SHOTS) return;
  mkdirSync(SHOTS, { recursive: true });
  await page.evaluate(() => document.fonts.ready);
  for (const [w, h, tag] of [
    [1280, 800, "wide"],
    [390, 844, "narrow"],
  ] as const) {
    await page.setViewportSize({ width: w, height: h });
    await page.screenshot({ path: join(SHOTS, `${name}-${tag}.png`), fullPage: true });
  }
  await page.setViewportSize({ width: 1280, height: 800 });
}

async function eyebrow(page: Page): Promise<string> {
  return (await page.getByTestId("setup-eyebrow").textContent()) ?? "";
}

async function noShortcutLine(page: Page): Promise<void> {
  assert.ok(!((await page.locator("body").textContent()) ?? "").includes("Alt+Shift+L"), "decision 2: no Alt+Shift+L");
}

describe("setup tab, desktop-app states (board E-Setup)", () => {
  const d = new FakeDaemon();
  let v: Vault;
  let page: Page;

  before(async () => {
    v = await startVault({ nativeDaemon: d });
  });

  after(async () => {
    await v?.close();
  });

  it("Choose: the desktop app card is RECOMMENDED only when the desktop app answers v2", async () => {
    d.running = false;
    try {
      const p = await v.openSetup();
      await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
      assert.ok(!((await p.getByTestId("pair-start").textContent()) ?? "").includes("RECOMMENDED"));
      await p.close();
    } finally {
      d.running = true;
    }
    page = await v.openSetup();
    await page.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "set up");
    await page.getByRole("heading", { name: "How should this browser get your vault?" }).waitFor();
    await page.getByText("Chromium on Linux · this computer", { exact: true }).waitFor();
    assert.match((await page.getByTestId("pair-start").textContent()) ?? "", /^RECOMMENDEDUse the desktop app on this computer/);
    assert.match((await page.getByTestId("standalone-setup").textContent()) ?? "", /Set up on its own/);
    await shot(page, "01-choose");
  });

  it("Pair · code 1: the code, large, with the extension's pairing timer", async () => {
    await page.getByTestId("pair-start").click();
    await page.getByTestId("pair-code").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "pair · 1 of 2");
    assert.equal(await page.getByTestId("pair-code").textContent(), d.pending?.code);
    assert.match((await page.getByTestId("pair-expires").textContent()) ?? "", /^expires in [0-3]:\d\d$/);
    await page.getByTestId("pair-only-if-asked").waitFor();
    await shot(page, "02-pair-code1");
  });

  it("Pair · enter code 2: typed input with a length hint and the no-window warning", async () => {
    assert.equal(d.typeCode(d.pending!.code!), "paired");
    await page.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "pair · 2 of 2");
    await page.getByLabel("Code from the Password Vault window").fill("s6-w m");
    assert.equal(await page.getByTestId("pair-code2-hint").textContent(), "4 of 6 characters");
    await page.getByTestId("pair-code2-text").getByText(WARNING, { exact: true }).waitFor();
    assert.match((await page.getByTestId("pair-confirm").textContent()) ?? "", /^PairEnter$/);
    await shot(page, "03-pair-code2");
  });

  it("Error · wrong code: one wrong code 2 stops the pairing", async () => {
    await page.getByTestId("pair-code2").fill("ZZZZZZ");
    await page.getByTestId("pair-code2").press("Enter");
    const failed = page.getByTestId("pair-failed");
    await failed.waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await failed.getAttribute("data-error"), "pair_code_mismatch");
    assert.equal(await eyebrow(page), "stopped");
    assert.equal(await failed.getByRole("alert").textContent(), "Doesn't match. Pairing stopped; start again.");
    await failed.getByTestId("pair-code2-text").getByText(WARNING, { exact: true }).waitFor();
    assert.equal(await page.getByTestId("pair-confirm").count(), 0);
    await page.getByTestId("pair-back").waitFor();
    await shot(page, "05-err-wrong-code");
  });

  it("Error · refused: danger tone, Start pairing again + Choose another way", async () => {
    await page.getByTestId("pair-again").click();
    await page.getByTestId("pair-code").waitFor({ state: "visible", timeout: 15_000 });
    await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_reveal");
    d.refuse("denied");
    const failed = page.getByTestId("pair-failed");
    await failed.waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await failed.getAttribute("data-error"), "pair_refused_denied");
    assert.equal(await page.getByTestId("setup-eyebrow").getAttribute("class"), "su-eye dng");
    await page.getByRole("heading", { name: "Pairing didn't finish" }).waitFor();
    assert.equal(await failed.getByRole("alert").textContent(), "Pairing was declined in the desktop app.");
    assert.equal(await page.getByTestId("pair-again").textContent(), "Start pairing again");
    assert.equal(await page.getByTestId("pair-back").textContent(), "Choose another way");
    await shot(page, "06-err-refused");
  });

  it("Error · cool-down: the text with the minutes left and a disabled 'Try again in M:SS'", async () => {
    d.pairCooldown = { retryAfterS: 240 };
    try {
      await page.getByTestId("pair-again").click();
      const failed = page.getByTestId("pair-failed");
      await page.locator('[data-testid="pair-failed"][data-error="pair_refused_cooldown"]').waitFor({ state: "visible", timeout: 15_000 });
      assert.equal(await failed.getByRole("alert").textContent(), "Too many pairing attempts; try again in 4 min");
      assert.ok(await page.getByTestId("pair-again").isDisabled());
      assert.match((await page.getByTestId("pair-again").textContent()) ?? "", /^Try again in [34]:\d\d$/);
      assert.equal(await page.getByTestId("setup-eyebrow").getAttribute("class"), "su-eye att");
      await shot(page, "07-err-cooldown");
    } finally {
      d.pairCooldown = null;
    }
    await page.close();
  });

  it("Pair · paired: done list without the shortcut line and without a host name", async () => {
    page = await v.openSetup();
    await page.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
    await page.getByTestId("pair-start").click();
    await page.getByTestId("pair-code").waitFor({ state: "visible", timeout: 15_000 });
    await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_reveal");
    assert.equal(d.typeCode(d.pending!.code!), "paired");
    await page.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
    await page.getByTestId("pair-code2").fill(d.pending!.code2!.toLowerCase());
    await page.getByTestId("pair-confirm").click();
    const done = page.getByTestId("pair-done");
    await done.waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "paired");
    assert.equal(await done.getByRole("status").textContent(), "Paired with Password Vault on this computer · Chromium on Linux");
    assert.deepEqual(await page.getByTestId("setup-next").locator("li").allTextContents(), [
      "Pin the extension: puzzle icon › pin Password Vault",
      "Click the key icon on any login page",
    ]);
    await noShortcutLine(page);
    await page.getByTestId("setup-close").waitFor();
    await shot(page, "04-paired");
    await page.close();
  });
});

describe("setup tab, standalone states (board E-Setup)", () => {
  let v: Vault;
  let page: Page;

  before(async () => {
    v = await startVault();
  });

  after(async () => {
    await v?.close();
  });

  async function toKeyStep(p: Page): Promise<void> {
    await p.getByTestId("setup-account").waitFor({ state: "visible", timeout: 15_000 });
    await p.getByLabel("Username").fill(v.harness.state.username);
    await p.getByLabel("Name for this browser").fill("E2E Chromium");
    await p.getByLabel("Master password").fill(v.harness.mp());
    await p.getByTestId("continue").click();
    await p.getByTestId("fingerprint").waitFor({ state: "visible", timeout: 120_000 });
  }

  it("Standalone · account: username, name for this browser, master password", async () => {
    page = await v.openSetup();
    await page.getByTestId("setup-account").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "set up on its own · 1 of 2");
    await page.getByRole("heading", { name: "Your account" }).waitFor();
    assert.equal(await page.getByLabel("Master password").getAttribute("type"), "password");
    assert.equal(await page.getByLabel("Name for this browser").inputValue(), "Chrome on Linux");
    await page.getByLabel("Username").fill("alice");
    await shot(page, "08-sa-account");
  });

  it("Error · browser can't run key step: the SecurityError text, setup stopped", async () => {
    await toKeyStep(page);
    await page.evaluate(() => {
      navigator.credentials.get = () => Promise.reject(new DOMException("refused", "SecurityError"));
    });
    await page.getByTestId("use-key").click();
    const refused = page.getByTestId("setup-key-refused");
    await refused.waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await eyebrow(page), "stopped");
    assert.equal(
      await refused.getByRole("alert").textContent(),
      "This browser won't run the security key step for the extension. Set up from the desktop app, or pair with it.",
    );
    await shot(page, "11-err-key-step");
    await page.evaluate(() => delete (navigator.credentials as { get?: unknown }).get);
    await page.getByTestId("setup-back").click();
    await page.getByTestId("setup-account").waitFor({ state: "visible", timeout: 15_000 });
  });

  it("Standalone · security key: a hint while the browser's own dialog is up, never a drawn dialog", async () => {
    await toKeyStep(page);
    assert.equal(await eyebrow(page), "set up on its own · 2 of 2");
    await page.getByRole("heading", { name: "Use your security key" }).waitFor();
    await page.evaluate(() => {
      const w = window as unknown as { pvTestFail?: () => void };
      navigator.credentials.get = () =>
        new Promise((_, reject) => {
          w.pvTestFail = () => reject(new DOMException("cancelled", "NotAllowedError"));
        });
    });
    await page.getByTestId("use-key").click();
    await page.getByTestId("key-wait-hint").waitFor({ state: "visible", timeout: 5_000 });
    assert.equal(await page.locator("[role=dialog], dialog").count(), 0, "no fake dialog");
    await shot(page, "09-sa-key");
    await page.evaluate(() => (window as unknown as { pvTestFail: () => void }).pvTestFail());
    await page.getByTestId("setup-error").getByText("The security key step was cancelled or failed. Try again.").waitFor({ timeout: 5_000 });
    await page.evaluate(() => delete (navigator.credentials as { get?: unknown }).get);
    await page.getByRole("button", { name: "Cancel" }).click();
    await page.getByTestId("setup-account").waitFor({ state: "visible", timeout: 15_000 });
  });

  it("Standalone · done: enrolled, with the done list", async () => {
    await toKeyStep(page);
    const auth = await v.addAuthenticator(page);
    await page.getByTestId("use-key").click();
    const done = page.getByTestId("setup-done");
    await done.waitFor({ state: "visible", timeout: 120_000 });
    assert.equal(await eyebrow(page), "set up on its own");
    await page.getByRole("heading", { name: "This browser is ready" }).waitFor();
    assert.match((await done.getByRole("status").textContent()) ?? "", /^Enrolled as “E2E Chromium”/);
    // Crypto §5.3 (D105 (h)): a fresh device shows the head the server served, for the user to check.
    const head = done.getByTestId("setup-first-head");
    await head.waitFor({ state: "visible", timeout: 5_000 });
    const headText = (await head.textContent()) ?? "";
    assert.ok(headText.startsWith(FRESH_DEVICE_CHECK), headText);
    assert.deepEqual(await head.locator("dt").allTextContents(), ["Change", "Made at", "By device", "Key epoch"]);
    const facts = await head.locator("dd").allTextContents();
    assert.match(facts[0]!, /^[1-9][\d ]*$/, "the change number");
    assert.match(facts[1]!, /^20\d\d-\d\d-\d\d \d\d:\d\d UTC$/, "its time");
    assert.ok(facts[2]!.trim() !== "", "the writer device");
    assert.match(facts[3]!, /^\d+$/, "the key epoch");
    await page.getByTestId("setup-next").waitFor();
    await noShortcutLine(page);
    await shot(page, "10-sa-done");
    await auth.cdp.detach().catch(() => undefined);
    await page.close();
    assert.equal((await v.view()).state, "unlocked");
  });

  it("Error · desktop app missing: plain text, no install command or URL", async () => {
    const p = await v.context.newPage();
    await p.goto(`${EXTENSION_ORIGIN}/pages/setup.html#pair`);
    const failed = p.getByTestId("pair-failed");
    await failed.waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await failed.getAttribute("data-error"), "no_desktop_app");
    assert.equal(await failed.getByRole("alert").textContent(), "The desktop app isn't installed on this computer.");
    const text = (await p.locator("body").textContent()) ?? "";
    assert.ok(!/\$ |https?:\/\/|paru|download/i.test(text), `no install command or URL: ${text}`);
    assert.equal(await p.getByTestId("pair-back").count(), 0, "switching: no first-run choice to go back to");
    await shot(p, "12-err-missing");
    await p.close();
  });

  it("already set up: the setup tab says so", async () => {
    const p = await v.openSetup();
    await p.getByTestId("setup-already").waitFor({ state: "visible", timeout: 15_000 });
    await shot(p, "13-already");
    await p.close();
  });
});
