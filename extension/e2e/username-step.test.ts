// F1: the identifier-only step of a multi-step login (docs/spec/form-fill.md §7.1; orchestrator
// 2026-11-19). A sign-in form whose only field the classifier types `username` (Polish bank
// "Identyfikator" + "Dalej", English mail "Email or phone" + "Next") gets the icon, and a fill writes the
// username alone, under the same rules as a normal fill (match D7, user-started, visibility). A
// newsletter box and a password-reset request (intent other) get no offer. Pages are our own fixtures
// (test/forms/), served from auth.example.org (a unique host, so matches are offered inline, DC-7).

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const FORMS = join(import.meta.dirname, "../../../test/forms");
const page = (p: string): ReturnType<typeof html> => html(readFileSync(join(FORMS, `${p}.html`), "utf8"));

function seed(): SeedLogin[] {
  return [{ title: "Bank Wiślany", username: "klient-4821", password: "synthetic-Step-7q4", urls: [{ mode: "host", value: "https://auth.example.org/" }] }];
}

async function waitClassified(p: Page): Promise<void> {
  await p.waitForFunction(() => document.documentElement.dataset["pvaultClassified"] !== undefined, undefined, { timeout: 15_000 });
}

async function waitOffer(p: Page): Promise<{ state: string; inline: number; otp: boolean }> {
  await p.waitForFunction(() => document.documentElement.dataset["pvaultOffer"] !== undefined, undefined, { timeout: 15_000 });
  return JSON.parse((await p.evaluate(() => document.documentElement.dataset["pvaultOffer"]))!) as { state: string; inline: number; otp: boolean };
}

/** A trusted click on the field, then on our icon once it has been visible long enough (P4A-1, P4A-3). */
async function openInline(p: Page, selector: string): Promise<Frame> {
  await p.click(selector);
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  const box = (await p.locator(selector).boundingBox())!;
  await p.waitForTimeout(600);
  await p.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = p.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await p.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

describe("identifier-only login step (F1)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: ["auth.example.org"],
      seed,
      routes: {
        "/id-pl": page("pl/bank-2krok-identyfikator"),
        "/id-en": page("en/mail-two-step-email"),
        "/newsletter": page("en/search-and-newsletter-only"),
        "/reset": page("pl/reset-hasla-email"),
      },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  for (const [path, field] of [
    ["/id-pl", 'input[data-fx="1"]'],
    ["/id-en", 'input[data-fx="2"]'],
  ] as const) {
    it(`${path}: the icon on the identifier, a fill writes the username only`, async () => {
      const p = await v.openSite("https", "auth.example.org", path);
      assert.deepEqual(await waitOffer(p), { state: "unlocked", inline: 1, otp: false });
      assert.equal(await p.locator(field).inputValue(), "", "nothing on load");
      const frame = await openInline(p, field);
      const row = frame.getByTestId("inline-match");
      await row.waitFor({ state: "visible", timeout: 10_000 });
      await p.waitForTimeout(800); // DC-7: ≥ 500 ms visible
      await row.click();
      await p.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
      assert.equal(await p.locator(field).inputValue(), "klient-4821");
      // The worker sent the content script no password at all for this step (orchestrator 2026-11-19).
      assert.equal(await p.evaluate(() => document.documentElement.dataset["pvaultLastFillHadPassword"]), "false");
      // No other field got anything (the password comes on the next page; never written here).
      const others = await p.evaluate((sel) => Array.from(document.querySelectorAll("input")).filter((i) => !i.matches(sel)).map((i) => i.value), field);
      assert.ok(others.every((x) => !x.includes("synthetic-Step")), "the password is never written on the identifier step");
      await p.close();
    });
  }

  for (const [path, field] of [
    ["/newsletter", 'input[data-fx="3"]'],
    ["/reset", 'input[data-fx="1"]'],
  ] as const) {
    it(`${path}: no offer and no icon (intent is not sign-in)`, async () => {
      const p = await v.context.newPage();
      await p.goto(v.sites.url("https", "auth.example.org", path));
      await waitClassified(p);
      await p.waitForTimeout(1_000);
      assert.equal(await p.evaluate(() => document.documentElement.dataset["pvaultOffer"]), undefined, "the frame reports no login");
      await p.click(field);
      await p.waitForTimeout(800);
      assert.notEqual(await p.evaluate(() => document.documentElement.dataset["pvaultInline"]), "icon");
      await p.close();
    });
  }
});
