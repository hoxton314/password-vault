// Phase 6 rotation side panel, e2e. Paired against the fake daemon (fake-daemon.ts + fake-rotation.ts):
// `rotation_open` → `rotation_pending_open` → a new tab → the card; badge + popup "Continue rotating";
// Open / This is the page / Remember this page with the other_host warning; Generate (page hints,
// network retry, policy refusal → presets → set policy); a typed password (weak warning, breach
// refusal); Fill and submit on a synthetic change page (values into old/new/confirm, submitted,
// fields cleared, `rotation_submitted` retried until ok, the suggestion); a type change clearing the
// fields; Verify (`fill_values which:candidate`); outcomes with the D24 wait ("Confirm in the desktop
// app") and a refusal; the unconfirmed wording. The new password must never be in the panel's DOM,
// the page's DOM (outside the filled inputs, cleared after submit) or the clipboard.
// Standalone (real harness + WASM): the panel and its Up next list (the harness can't seed an item
// into rotation, so the card flow is covered paired only).
//
// The panel runs as `sidepanel.html` in a tab (Playwright can't click Edge's side panel); the site tab
// is made the active tab first, as e2e/flows.ts does for the popup.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type FakeRotationState, ROT_CANDIDATE, ROT_CURRENT_PW, installRotation } from "./fake-rotation.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";
import { EXTENSION_ORIGIN } from "./support.js";

const HOST = "login.example.test";

const CHANGE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<h1>Change your password</h1>
<form id="f" action="/changed" method="post">
<label>Current password <input type="password" name="old" autocomplete="current-password"></label>
<label>New password <input type="password" name="new" autocomplete="new-password" passwordrules="minlength: 20; required: upper; required: digit;" minlength="20" maxlength="64" pattern=".{20,64}"></label>
<label>Confirm new password <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">Change password</button>
</form>
<script>
document.getElementById("f").addEventListener("submit", (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  window.__got = { old: fd.get("old"), new: fd.get("new"), confirm: fd.get("confirm") };
  setTimeout(() => { const p = document.createElement("p"); p.textContent = "Your password has been changed."; document.body.append(p); }, 50);
});
</script></body></html>`;

// A hostile change page: the new field turns into a text field as soon as a value goes in (M5).
const RETYPE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="/changed" method="post">
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" id="n" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
<button type="submit">Change</button>
</form>
<script>
document.getElementById("n").addEventListener("input", (e) => { e.target.type = "text"; });
document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); window.__got = "submitted"; });
</script></body></html>`;

// F0: the old field's input handler looks at the other fields: every value must already be in (all
// written before any event runs page code), so it can't hide or swap a field between check and write.
const PEEK_PAGE = CHANGE_PAGE.replace(
  "<script>",
  `<script>
const peek = (e) => { window.__peek = window.__peek ?? Array.from(document.querySelectorAll("input")).map((i) => i.value !== ""); };
document.querySelector("input[name=old]").addEventListener("input", peek);
`,
);

const LOGIN = `<!doctype html><html><head><meta charset="utf-8"><title>Login</title></head><body>
<form action="/done" method="post">
<label>Email <input type="email" name="email" autocomplete="username"></label>
<label>Password <input type="password" name="password" autocomplete="current-password"></label>
<button type="submit">Sign in</button>
</form></body></html>`;

async function openPanel(v: Vault, site: Page): Promise<Page> {
  const panel = await v.context.newPage();
  await site.bringToFront();
  await panel.goto(`${EXTENSION_ORIGIN}/sidepanel.html`);
  await panel.locator("main[data-state]").waitFor({ state: "visible", timeout: 15_000 });
  return panel;
}

async function noSecretIn(page: Page, what: string): Promise<void> {
  const htmlText = await page.content();
  assert.ok(!htmlText.includes(ROT_CANDIDATE), `the new password is not in ${what}`);
  assert.ok(!htmlText.includes(ROT_CURRENT_PW), `the current password is not in ${what}`);
  const values = await page.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.value));
  assert.ok(!values.includes(ROT_CANDIDATE), `no input of ${what} holds the new password`);
}

async function waitFor(pred: () => boolean | Promise<boolean>, what: string, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await pred())) {
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function badgeOf(v: Vault, tabId: number): Promise<string> {
  return v.sw.evaluate(async (id) => (globalThis as unknown as { chrome: { action: { getBadgeText(d: { tabId: number }): Promise<string> } } }).chrome.action.getBadgeText({ tabId: id }), tabId);
}

async function tabIdOf(v: Vault, url: string): Promise<number> {
  return v.sw.evaluate(async (u) => {
    const tabs = await (globalThis as unknown as { chrome: { tabs: { query(q: object): Promise<Array<{ id: number; url: string }>> } } }).chrome.tabs.query({});
    return tabs.find((t) => t.url.startsWith(u))!.id;
  }, url);
}

/** Pairs the browser with the fake daemon (the paired.test.ts flow, condensed). */
async function pair(v: Vault, d: FakeDaemon): Promise<void> {
  const p = await v.openSetup();
  await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-start").click();
  const codeEl = p.getByTestId("pair-code");
  await codeEl.waitFor({ state: "visible", timeout: 15_000 });
  await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_reveal");
  assert.equal(d.typeCode((await codeEl.textContent()) ?? ""), "paired");
  await p.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-code2").fill(d.pending?.code2 ?? "");
  await p.getByTestId("pair-confirm").click();
  await p.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
  await p.close();
}

describe("rotation side panel, paired (fake daemon)", () => {
  const d = new FakeDaemon();
  let v: Vault;
  let s: FakeRotationState;
  let base = "";

  before(async () => {
    v = await startVault({
      nativeDaemon: d,
      routes: {
        "/change": html(CHANGE_PAGE),
        "/strict": html(CHANGE_PAGE.replace('pattern=".{20,64}"', 'pattern="[A-Za-z0-9]+"')),
        "/retype": html(RETYPE_PAGE),
        "/peek": html(PEEK_PAGE),
        "/signin": html(LOGIN),
        "/": html("<p>home</p>"),
        "/.well-known/change-password": html("<p>Account settings</p>"),
      },
    });
    base = `https://${HOST}:${v.sites.httpsPort}`;
    s = installRotation(d, HOST, base);
    await pair(v, d);
    await waitFor(async () => (await v.view()).state === "unlocked", "paired unlock");
  });

  after(async () => {
    await v?.close();
  });

  it("rotation_open: the pending open target in a new tab, the panel enabled, the badge, Continue rotating", async () => {
    s.pendingOpen = { vault_id: "dmF1bHQtcm90", item_id: "aXRlbS1yb3Q", url: `${base}/change` };
    // Seen in CI now and then: the new page is not on the target (path "/"), and does not get there
    // within 15 s either. Cause not known yet, so the error names where it is, what else is open and
    // which requests failed (a `chrome-error://chromewebdata/` page also has the path "/").
    const failed: string[] = [];
    const onFailed = (r: { url(): string; failure(): { errorText: string } | null }): void => void failed.push(`${r.url()}: ${r.failure()?.errorText ?? "?"}`);
    v.context.on("requestfailed", onFailed);
    const opened = v.context.waitForEvent("page", { timeout: 15_000 });
    d.event("rotation_open");
    const site = await opened;
    await site.waitForURL(`${base}/change`, { timeout: 15_000 }).catch((e) => {
      const open = v.context.pages().map((p) => p.url());
      throw new Error(`the new tab is at ${JSON.stringify(site.url())}, not ${base}/change; open pages: ${JSON.stringify(open)}; failed requests: ${JSON.stringify(failed)}`, { cause: e });
    });
    v.context.off("requestfailed", onFailed);
    assert.equal(new URL(site.url()).pathname, "/change");
    assert.ok(s.log.some((l) => l.kind === "rotation_pending_open"));
    const tabId = await tabIdOf(v, `${base}/change`);
    await waitFor(async () => (await badgeOf(v, tabId)) === "↻", "the ↻ badge");

    // The popup's "Continue rotating <title>" (the click opens the side panel: a user gesture).
    const popup = await v.openPopup(site);
    await popup.getByTestId("continue-rotating").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await popup.getByTestId("continue-rotating").textContent(), "Continue rotating Rotating Mail");
    await popup.close();

    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-card").waitFor({ state: "visible", timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-title").textContent(), "Rotating Mail");
    assert.equal(await panel.getByTestId("rot-sub").textContent(), `rot@example.test · ${HOST}`);
    assert.equal(await panel.getByTestId("rot-category").textContent(), "email");
    assert.equal(await panel.getByTestId("rot-step-1").getAttribute("data-state"), "now");
    await panel.close();
    await site.close();
  });

  it("Open, This is the page, Remember this page (the other_host warning, verbatim)", async () => {
    const site = await v.openSite("https", HOST, "/signin");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-card").waitFor({ state: "visible", timeout: 15_000 });
    // Plan step 3, "by hand" (steps 3–5 offer to remember the page). (Chromium doesn't navigate an
    // extension's tabs.update to a `/.well-known/change-password` URL in this headless setup, so the
    // well-known step's Open is covered by the unit tests.)
    await panel.getByTestId("rot-open-2").click();
    await waitFor(() => new URL(site.url()).pathname === "/", "navigated to the site's root");
    // "This is the page" is offered for the page the panel shows (the tab's URL; refused if it moved on).
    await waitFor(async () => (await panel.getByTestId("rot-card").getAttribute("data-page")) === site.url(), "the panel shows the new page");
    await panel.getByTestId("rot-found-2").click();
    await panel.getByTestId("rot-found-ok-2").waitFor({ timeout: 10_000 });
    const rec = s.log.find((l) => l.kind === "rotation_record_discovery")!;
    assert.equal(rec.fields["found_by"], "by_hand");
    assert.equal(typeof rec.fields["locating_ms"], "number");
    s.learnOtherHost = true;
    await panel.getByTestId("rot-learn").click();
    await panel.getByTestId("rot-other-host").waitFor({ timeout: 10_000 });
    assert.equal(await panel.getByTestId("rot-other-host").textContent(), "This page is on another site than the login. It's only used to open the page; it never fills there.");
    assert.equal(s.log.find((l) => l.kind === "rotation_learn_url")!.fields["url"], site.url());
    // Navigating never asked for a value (rule 2).
    assert.ok(!s.log.some((l) => l.kind === "rotation_fill_values"));
    await panel.close();
    await site.close();
  });

  it("Generate: network → retry, policy refusal → presets + typed (weak, breached), then success with the page's hints", async () => {
    const site = await v.openSite("https", HOST, "/change");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-generate").waitFor({ timeout: 15_000 });

    s.generateError = "network";
    await panel.getByTestId("rot-generate").click();
    await panel.getByTestId("rot-generate-error").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-generate-error").textContent(), "Couldn't check the new password against breach lists. Nothing was saved. Retry");
    assert.equal(await panel.getByTestId("rot-generate").textContent(), "Retry");

    s.generateError = "below_floor";
    await panel.getByTestId("rot-generate").click();
    await panel.getByTestId("rot-presets").waitFor({ timeout: 15_000 });
    assert.ok(await panel.getByTestId("rot-type").isVisible(), "Type a password instead is offered");
    s.generateError = "below_floor";
    await panel.getByTestId("rot-preset-alphanumeric").click();
    await waitFor(() => s.log.some((l) => l.kind === "rotation_set_generator_policy"), "set policy");
    const pol = s.log.find((l) => l.kind === "rotation_set_generator_policy")!.fields["policy"] as Record<string, unknown>;
    assert.deepEqual(pol["required"], ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"]);

    // Typed by hand (Q8): masked, in the panel; a breach hit is refused verbatim; a weak one warns.
    await panel.getByTestId("rot-type").click();
    const typed = panel.getByTestId("rot-typed");
    assert.equal(await typed.getAttribute("type"), "password");
    await typed.fill("breached-synthetic-1");
    await panel.getByTestId("rot-typed-save").click();
    await panel.getByTestId("rot-message").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-message").textContent(), "This password is in a breach list. Pick another.");
    assert.equal(s.has_candidate, false);
    await panel.getByTestId("rot-typed").fill("short1");
    await panel.getByTestId("rot-typed-save").click();
    await panel.getByTestId("rot-weak").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-weak").textContent(), "Weak: under 60 bits. Use it only if the site allows nothing better.");
    assert.match((await panel.getByTestId("rot-candidate").textContent()) ?? "", /^6 characters · ≈ 33 bits · kept as pending$/);

    // Back to a generated one: the rejected-candidate path resets it (the site "refused" the typed one).
    s.has_candidate = false;
    s.sub_step = "signing_in";
    await panel.reload();
    await panel.getByTestId("rot-generate").click();
    await panel.getByTestId("rot-candidate").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-candidate").textContent(), "24 characters · ≈ 150 bits · kept as pending");
    const g = s.log.filter((l) => l.kind === "rotation_generate").at(-1)!;
    assert.deepEqual(g.fields["page_hints"], { passwordrules: "minlength: 20; required: upper; required: digit;", min_length: 20, max_length: 64 });
    assert.equal(g.fields["url"], `${base}/change`);
    await noSecretIn(panel, "the panel");
    await panel.close();
    await site.close();
  });

  it("Fill and submit: one click fills old/new/confirm, submits, clears; submitted retried; a suggestion", async () => {
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    s.submittedFailures = 2;
    const site = await v.openSite("https", HOST, "/change");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-step-3").getByText("Fill and submit", { exact: true }).first().waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-step-3").getAttribute("data-state"), "now");
    await panel.getByTestId("rot-fill-submit").click();
    await panel.getByTestId("rot-suggestion").waitFor({ timeout: 20_000 });
    assert.equal(await panel.getByTestId("rot-suggestion").textContent(), "Suggestion: the page says the password was changed. Check, then pick below.");
    const got = await site.evaluate(() => (window as unknown as { __got: unknown }).__got);
    assert.deepEqual(got, { old: ROT_CURRENT_PW, new: ROT_CANDIDATE, confirm: ROT_CANDIDATE });
    // M6: the fields don't keep the secrets; the page's DOM never had them outside the inputs.
    assert.deepEqual(await site.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.value)), ["", "", ""]);
    await noSecretIn(site, "the change page");
    await noSecretIn(panel, "the panel");
    await waitFor(() => s.log.filter((l) => l.kind === "rotation_submitted").length === 3, "rotation_submitted retried until ok", 20_000);
    assert.equal(s.sub_step, "submitted");
    // One fill request, for the page's own URL (rule 2).
    const fv = s.log.filter((l) => l.kind === "rotation_fill_values");
    assert.equal(fv.length, 1);
    assert.equal(fv[0]!.fields["url"], `${base}/change`);
    // Nothing on the clipboard (rule 3), where the browser lets the test read it.
    await v.context.grantPermissions(["clipboard-read"], { origin: base }).catch(() => undefined);
    const clip = await site.evaluate(() => navigator.clipboard.readText().catch(() => null)).catch(() => null);
    if (typeof clip === "string") assert.ok(!clip.includes(ROT_CANDIDATE), "the new password is not on the clipboard");
    await panel.close();
    await site.close();
  });

  it("Verify fills the login form with the candidate; Rotated waits for the desktop app's prompt", async () => {
    const site = await v.openSite("https", HOST, "/signin");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-verify").waitFor({ timeout: 15_000 });
    assert.match((await panel.getByTestId("rot-verify").textContent()) ?? "", /Sign out and back in to check/);
    await panel.getByTestId("rot-fill-new").click();
    await waitFor(async () => (await site.locator('input[type="password"]').inputValue()) === ROT_CANDIDATE, "the candidate in the login form");
    const fv = s.log.filter((l) => l.kind === "fill_values").at(-1)!;
    assert.equal(fv.fields["which"], "candidate");
    assert.equal(s.sub_step, "verifying");
    assert.equal(await panel.getByTestId("rot-both-kept").textContent(), "Until you pick, both passwords are kept: the new one as pending, the old one in history.");

    // D24: the desktop app asks; the panel says so and waits. Refused first, then confirmed.
    s.prompt = "refuse";
    s.promptMs = 1_500;
    await panel.getByTestId("rot-rotated").click();
    await panel.getByText("Confirm in the desktop app (PIN or master password)", { exact: true }).waitFor({ timeout: 10_000 });
    await panel.getByText("Not confirmed in the desktop app.", { exact: true }).waitFor({ timeout: 10_000 });
    assert.notEqual(s.state, "rotated");
    s.prompt = "accept";
    await panel.getByTestId("rot-rotated").click();
    await panel.getByTestId("rot-none").waitFor({ timeout: 15_000 });
    assert.equal(s.state, "rotated");
    await noSecretIn(panel, "the panel");
    await panel.close();
    await site.close();
  });

  it("a type change after the fill clears the fields, submits nothing and sets the candidate aside (M5)", async () => {
    s.state = "in_progress";
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    const site = await v.openSite("https", HOST, "/retype");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-fill-submit").click();
    await panel.getByTestId("rot-message").waitFor({ timeout: 15_000 });
    assert.equal(
      await panel.getByTestId("rot-message").textContent(),
      "A password field changed type after the fill, so it was cleared. The page may have read the new password, so it was set aside (kept in this login's history). Generate a new one.",
    );
    assert.equal(await site.evaluate(() => (window as unknown as { __got?: unknown }).__got ?? null), null);
    assert.deepEqual(await site.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.value)), ["", "", ""]);
    await panel.close();
    await site.close();
  });

  it("every value is in before the page's first input event runs (F0: no change between check and write)", async () => {
    s.state = "in_progress";
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    const site = await v.openSite("https", HOST, "/peek");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-fill-submit").click();
    await waitFor(async () => (await site.evaluate(() => (window as unknown as { __got?: unknown }).__got ?? null)) !== null, "the form submitted");
    assert.deepEqual(await site.evaluate(() => (window as unknown as { __peek?: unknown }).__peek), [true, true, true]);
    assert.deepEqual(await site.evaluate(() => (window as unknown as { __got: unknown }).__got), { old: ROT_CURRENT_PW, new: ROT_CANDIDATE, confirm: ROT_CANDIDATE });
    await panel.close();
    await site.close();
  });

  it("a form that rejects the new password (its own validation) is not submitted, and cleared", async () => {
    s.state = "in_progress";
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    const before = s.log.filter((l) => l.kind === "rotation_submitted").length;
    const site = await v.openSite("https", HOST, "/strict");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-fill-submit").click();
    await panel.getByTestId("rot-message").waitFor({ timeout: 15_000 });
    // P6E-3: the values were in the page; the form itself wasn't sent.
    assert.equal(
      await panel.getByTestId("rot-message").textContent(),
      "The new password was typed into the page, but the page's form refused it (its own checks), so the form wasn't sent. The fields were cleared.",
    );
    assert.equal(await site.evaluate(() => (window as unknown as { __got?: unknown }).__got ?? null), null);
    assert.deepEqual(await site.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.value)), ["", "", ""]);
    assert.equal(s.log.filter((l) => l.kind === "rotation_submitted").length, before, "not marked submitted");
    await panel.close();
    await site.close();
  });

  it("an unconfirmed item: both passwords, and the destructive choices say it was never submitted", async () => {
    s.state = "in_progress";
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    s.unconfirmed = true;
    const site = await v.openSite("https", HOST, "/change");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-unconfirmed").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-unconfirmed").textContent(), "Unconfirmed password change: try the new password on the site");
    const never = panel.getByTestId("rot-never-submitted");
    assert.match((await never.textContent()) ?? "", /^The new password was never submitted/);
    assert.equal(await panel.getByTestId("rot-never-skip").getAttribute("aria-label"), "The new password was never submitted: skip for now");
    assert.equal(await panel.getByTestId("rot-fill-submit").count(), 0, "no Fill and submit for an unconfirmed item");
    await panel.getByTestId("rot-never-skip").click();
    await panel.getByTestId("rot-never-skip-week").click();
    await panel.getByTestId("rot-none").waitFor({ timeout: 15_000 });
    const o = s.log.filter((l) => l.kind === "rotation_outcome").at(-1)!;
    assert.deepEqual(o.fields, { vault_id: "dmF1bHQtcm90", item_id: "aXRlbS1yb3Q", outcome: "skip", snooze: "week" });
    await panel.close();
    await site.close();
  });
});

describe("rotation side panel, standalone (real WASM)", () => {
  let v: Vault;
  before(async () => {
    v = await startVault();
    await v.enrol();
  });
  after(async () => {
    await v?.close();
  });

  it("the panel shows Up next from rotationQueue and nothing to rotate on the page", async () => {
    const site = await v.openSite("https", "login.example.test");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-none").waitFor({ timeout: 15_000 });
    await panel.getByTestId("rot-upnext").waitFor({ timeout: 15_000 });
    await panel.getByTestId("rot-upnext-empty").waitFor({ timeout: 15_000 });
    assert.equal(await panel.locator("main").getAttribute("data-mode"), "standalone");
    await v.lock();
    await panel.getByTestId("rot-locked").waitFor({ timeout: 15_000 });
    await panel.close();
    await site.close();
  });
});
