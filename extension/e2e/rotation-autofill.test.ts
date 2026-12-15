// Phase 6, ordinary autofill during rotation (rotation-agent §2.6; PHASE6-IPC §3, §4, §6.5):
// - paired, against the fake daemon: an item `in_progress` gets no "Update password?" bar (a control
//   run without the flag does), an *unconfirmed* item has "Current" + "New (unconfirmed)" rows in the
//   popup and in the page, the second filled / copied through `fill_values which:"candidate"`;
// - standalone, against the real server (ext-harness): the offscreen document runs `hibpCheckStep()`
//   right after unlock, paced by its answers, nothing while locked, again after the next unlock. The
//   e2e proxy answers `/v1/hibp/ranges` itself (empty ranges, flows.ts), so the check finishes in one
//   or two steps without reaching the real HIBP. The harness can't seed an item into rotation, so the
//   rotation flags are covered via the fake daemon only.
// Synthetic data only.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { LOGIN_PAGE, html } from "./sites.js";

const VID = "dmF1bHQtMQ";
const IID = "aXRlbS0x";
const PASSWORD = "synthetic-Current-4k!p";
const CANDIDATE = "synthetic-Candidate-8w#z";
const DONE = html("<!doctype html><title>Welcome</title><p>Signed in.</p>");

type Flags = { in_progress: boolean; unconfirmed: boolean } | undefined;

function seedDaemon(d: FakeDaemon, rotation: () => Flags): void {
  d.answers["match"] = (f) => {
    const ok = typeof f["url"] === "string" && new URL(f["url"]).hostname === "login.example.test";
    const r = rotation();
    return {
      result: {
        matches: ok
          ? [
              {
                vault_id: VID,
                item_id: IID,
                title: "Rotating Login",
                username: "rot@example.test",
                tier: "exact_host",
                flags: {},
                has_totp: false,
                sensitive: false,
                ...(r ? { rotation: r } : {}),
              },
            ]
          : [],
        siblings: [],
        context_warning: null,
      },
    };
  };
  d.answers["fill_values"] = (f) => {
    if (new URL(String(f["url"])).hostname !== "login.example.test") return { error: "no_match" };
    if (f["which"] === "candidate") return rotation()?.unconfirmed ? { result: { username: "rot@example.test", password: CANDIDATE } } : { error: "no_candidate" };
    return { result: { username: "rot@example.test", password: PASSWORD } };
  };
  d.answers["find_for_save"] = () => ({ result: { action: "update", vault_id: VID, item_id: IID } });
  d.answers["update_password"] = () => ({ result: null });
  // P6E-6: the quick view still copies the username (an ordinary copy; never the candidate).
  d.answers["copy_value"] = (f) => (f["field"] === "username" ? { result: { value: "rot@example.test" } } : { error: "not_offered" });
}

async function pair(v: Vault, d: FakeDaemon): Promise<void> {
  const p = await v.openSetup();
  await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-start").click();
  await p.getByTestId("pair-code").waitFor({ state: "visible", timeout: 15_000 });
  await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_begin + pair_reveal");
  assert.equal(d.typeCode(d.pending!.code!), "paired");
  await p.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-code2").fill(d.pending!.code2!);
  await p.getByTestId("pair-confirm").click();
  await p.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
  await p.close();
}

async function hasBar(page: Page): Promise<boolean> {
  return page.evaluate(() => document.querySelector("[data-pvault-save-bar]") !== null);
}

async function signIn(v: Vault, pw: string): Promise<Page> {
  const page = await v.openSite("https", "login.example.test");
  await page.locator('input[type="email"]').fill("rot@example.test");
  await page.locator('input[type="password"]').fill(pw);
  await Promise.all([page.waitForURL(/\/done$/, { timeout: 30_000 }), page.getByRole("button", { name: "Sign in" }).click()]);
  return page;
}

/** As in fill.test.ts: a trusted click on the field, then on our icon; returns the inline iframe. */
async function openInline(page: Page, selector: string): Promise<Frame> {
  await page.click(selector);
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  const box = (await page.locator(selector).boundingBox())!;
  await page.waitForTimeout(600);
  await page.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

const lastFill = (d: FakeDaemon): Record<string, unknown> => d.log.filter((l) => l.msg["type"] === "fill_values").at(-1)!.msg;

describe("autofill during rotation, paired (fake daemon)", () => {
  const d = new FakeDaemon();
  let rotation: Flags = undefined;
  seedDaemon(d, () => rotation);
  let v: Vault;

  before(async () => {
    v = await startVault({ nativeDaemon: d, routes: { "/done": DONE, "/login": html(LOGIN_PAGE) } });
    await pair(v, d);
    await v.waitForState("unlocked");
  });

  after(async () => {
    await v?.close();
  });

  it("in_progress: no 'Update password?' bar (a control run without the flag shows it)", async () => {
    rotation = undefined;
    const control = await signIn(v, "synthetic-Typed-1x");
    for (let i = 0; i < 100 && !(await hasBar(control)); i++) await control.waitForTimeout(150);
    assert.equal(await hasBar(control), true, "control: the update bar shows");
    await control.close();

    rotation = { in_progress: true, unconfirmed: false };
    const from = d.log.length;
    const page = await signIn(v, "synthetic-Typed-2y");
    await d.waitFor(() => d.log.slice(from).some((l) => l.msg["type"] === "find_for_save"), 10_000, "find_for_save");
    await page.waitForTimeout(3_000);
    assert.equal(await hasBar(page), false, "no bar for an item being rotated");
    // Nor a pending update in the popup.
    const popup = await v.openPopup(page);
    await popup.locator('main[data-state="unlocked"]').waitFor({ timeout: 15_000 });
    await popup.waitForTimeout(800);
    assert.equal(await popup.getByTestId("pending-save").evaluate((n) => n.childElementCount), 0, "the pending-save panel stays empty");
    await popup.close();
    await page.close();
  });

  it("unconfirmed: popup rows Current + New (unconfirmed); the second fills the candidate, never copies it (P6E-6)", async () => {
    rotation = { in_progress: true, unconfirmed: true };
    const page = await v.openSite("https", "login.example.test");
    const popup = await v.openPopup(page);
    const rows = popup.getByTestId("frame-top").getByTestId("match");
    await rows.first().waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await rows.count(), 2);
    assert.deepEqual(await rows.evaluateAll((ls) => ls.map((l) => l.getAttribute("data-which"))), ["current", "candidate"]);
    assert.match((await rows.nth(0).textContent()) ?? "", /rot@example\.test · Current/);
    const cand = popup.locator('[data-testid="match"][data-which="candidate"]');
    assert.match((await cand.textContent()) ?? "", /rot@example\.test · New \(unconfirmed\)/);
    assert.ok(!((await popup.content()).includes(CANDIDATE)), "the candidate is never shown");
    await cand.hover();
    await cand.getByTestId("fill").click({ timeout: 10_000 });
    await page.waitForFunction((pw) => (document.querySelector("input[name=password]") as HTMLInputElement).value === pw, CANDIDATE, { timeout: 15_000 });
    assert.equal(lastFill(d)["which"], "candidate");
    await popup.close().catch(() => undefined);

    // P6E-6 (lead decision 4): the row's quick view has no password copy; "New (unconfirmed)" is
    // fill-only (M4: never on the clipboard). The username copy stays.
    const p2 = await v.openPopup(page);
    const c2 = p2.locator('[data-testid="match"][data-which="candidate"]');
    await c2.getByTestId("row-open").click({ timeout: 15_000 });
    const item = p2.getByTestId("item-view");
    await item.getByTestId("candidate-fill-only").waitFor({ timeout: 15_000 });
    assert.equal(await item.getByTestId("candidate-fill-only").textContent(), "The new (unconfirmed) password is only filled, never copied.");
    assert.equal(await item.getByTestId("copy-password").count(), 0);
    const before = d.log.length;
    await p2.keyboard.press("Alt+KeyP");
    await item.getByTestId("copy-username").click({ timeout: 10_000 });
    await item.getByTestId("copy-status").getByText(/Username copied/).waitFor({ timeout: 15_000 });
    assert.equal(d.log.slice(before).some((l) => l.msg["type"] === "fill_values" || (l.msg["type"] === "copy_value" && l.msg["field"] === "password")), false);
    await p2.close();
    await page.close();
  });

  it("unconfirmed: two in-page rows; the New (unconfirmed) one fills via which:'candidate'", async () => {
    rotation = { in_progress: true, unconfirmed: true };
    const page = await v.openSite("https", "login.example.test");
    const frame = await openInline(page, "input[name=email]");
    const rows = frame.getByTestId("inline-match");
    await rows.first().waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await rows.count(), 2);
    assert.equal(await frame.locator('[data-which="current"] .c-row-s').textContent(), "rot@example.test · Current");
    assert.equal(await frame.locator('[data-which="candidate"] .c-row-s').textContent(), "rot@example.test · New (unconfirmed)");
    await page.waitForTimeout(800); // DC-7: ≥ 500 ms visible
    await frame.locator('[data-which="candidate"]').click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await page.locator("input[name=password]").inputValue(), CANDIDATE);
    assert.equal(lastFill(d)["which"], "candidate");
    await page.close();

    // Not unconfirmed: one row, no `which` sent.
    rotation = { in_progress: true, unconfirmed: false };
    const p2 = await v.openSite("https", "login.example.test");
    const f2 = await openInline(p2, "input[name=email]");
    await f2.getByTestId("inline-match").first().waitFor({ state: "visible", timeout: 10_000 });
    assert.equal(await f2.getByTestId("inline-match").count(), 1);
    await p2.waitForTimeout(800);
    await f2.getByTestId("inline-match").click();
    await p2.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 10_000 });
    assert.equal(await p2.locator("input[name=password]").inputValue(), PASSWORD);
    assert.equal("which" in lastFill(d), false);
    await p2.close();
  });
});

describe("standalone HIBP pacing (real server, stubbed ranges)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault();
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  const waitFor = async (pred: () => boolean, ms: number, what: string): Promise<void> => {
    const end = Date.now() + ms;
    while (!pred()) {
      if (Date.now() > end) throw new Error(`${what} not within ${ms} ms`);
      await new Promise((r) => setTimeout(r, 100));
    }
  };

  it("steps right after unlock, ≥ 3 s apart, nothing while locked, again after the next unlock", async () => {
    await waitFor(() => v.hibpRequests.length >= 1, 30_000, "first HIBP step after unlock");
    // The check is small (the seed's few logins + decoys): let it finish; steps stay paced.
    await new Promise((r) => setTimeout(r, 8_000));
    const steps = v.hibpRequests.slice();
    for (let i = 1; i < steps.length; i++) assert.ok(steps[i]!.at - steps[i - 1]!.at >= 2_900, `steps ${i - 1}→${i} paced`);
    assert.ok(steps.every((s) => s.prefixes >= 1));
    // Idle now (next check in 24 h): no further request.
    const n = v.hibpRequests.length;
    await new Promise((r) => setTimeout(r, 4_000));
    assert.equal(v.hibpRequests.length, n, "idle after the check finished");
    // Autofill still works while the pacer exists (a step's `busy` is waited out).
    const popup = await v.openPopup(await v.openSite("https", "login.example.test"));
    await popup.getByTestId("frame-top").getByTestId("match").first().waitFor({ state: "visible", timeout: 15_000 });
    await popup.close();

    await v.lock();
    await v.waitForWiped();
    const locked = v.hibpRequests.length;
    await new Promise((r) => setTimeout(r, 4_000));
    assert.equal(v.hibpRequests.length, locked, "nothing while locked");

    await v.unlock();
    await waitFor(() => v.hibpRequests.length > locked, 30_000, "a new check after the next unlock");
  });
});
