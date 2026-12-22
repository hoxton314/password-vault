// Save/update prompt and generator against the real server (ext-harness), BRIEF-P4 save agent:
// - a new account on a synthetic site → bar → Save → the login is in the vault for exactly that host
//   (D7: a sibling host prompts again, the same host doesn't);
// - change password on a seeded item's site → Update → the new password is the stored one;
// - same password → no bar; a fetch-driven (SPA) login shows the bar on the same page;
// - locked at capture → nothing is kept, no bar, no offscreen document (review A C3); a lock between
//   capture and bar drops the pending save (wiped on lock);
// - the bar shows only on the capture's host; a login posted to another site is in the popup only
//   (P4A-3);
// - generator: copy, fill into the page, then the submit prompts Save with the generated password;
// - measured: a page CSP `frame-src 'none'` vs the extension's bar iframe.
// Synthetic data only; the MP and passwords are never logged.

import assert from "node:assert/strict";
import type { IncomingMessage, ServerResponse } from "node:http";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { DEFAULT_HOSTS, type Vault, startVault } from "./flows.js";
import { LOGIN_PAGE, html } from "./sites.js";

const DONE = html("<!doctype html><title>Welcome</title><p>Signed in.</p>");

const CHANGE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form action="/done" method="post">
<input type="text" name="user" autocomplete="username" value="alice@example.test" hidden>
<label>Current <input type="password" name="current" autocomplete="current-password"></label>
<label>New <input type="password" name="new" autocomplete="new-password"></label>
<label>Repeat <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">Change</button>
</form></body></html>`;

const SIGNUP_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Sign up</title></head><body>
<form action="/done" method="post">
<label>Username <input type="text" name="user" autocomplete="username"></label>
<label>Password <input type="password" name="pw" autocomplete="new-password"></label>
<label>Confirm <input type="password" name="pw2" autocomplete="new-password"></label>
<button type="submit">Create account</button>
</form></body></html>`;

// A fetch-driven login: no form submit, the fields go away after the fetch.
const SPA_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>App</title></head><body>
<div id="app"><input type="email" id="u" autocomplete="username"><input type="password" id="p">
<span role="button" id="go" tabindex="0">Log in</span></div>
<script>
document.getElementById("go").addEventListener("click", async () => {
  await fetch("/api/login", { method: "POST", body: "x" });
  document.getElementById("app").replaceChildren("Welcome");
});
</script></body></html>`;

function slowDone(ms: number) {
  return (_req: IncomingMessage, res: ServerResponse): void => {
    setTimeout(() => DONE(_req, res), ms);
  };
}

function cspLogin(_req: IncomingMessage, res: ServerResponse): void {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self'; frame-src 'none'; child-src 'none'" });
  res.end(LOGIN_PAGE.replace('action="/done"', 'action="/csp-done"'));
}

function cspDone(_req: IncomingMessage, res: ServerResponse): void {
  res.writeHead(200, { "content-type": "text/html; charset=utf-8", "content-security-policy": "default-src 'self'; frame-src 'none'; child-src 'none'" });
  res.end("<!doctype html><title>Welcome</title><p>Signed in.</p>");
}

// A login form on one site that posts to another (P4A-3: the bar stays with the capture's host).
function xsite(req: IncomingMessage, res: ServerResponse): void {
  const port = req.socket.localPort;
  res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
  res.end(LOGIN_PAGE.replace('action="/done"', `action="https://spa.example.test:${port}/done"`));
}

const HOSTS = [...DEFAULT_HOSTS, "new.example.test", "sub.new.example.test", "spa.example.test", "csp.example.test", "gen.example.test", "slow.example.test", "missed.example.test", "never.example.test"];

async function barFrame(page: Page, timeoutMs = 15_000): Promise<Frame> {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const f = page.frames().find((x) => x.url().includes("/notify.html"));
    if (f) {
      const msg = f.getByTestId("message");
      try {
        await msg.waitFor({ state: "visible", timeout: Math.max(1, deadline - Date.now()) });
        return f;
      } catch {
        // fall through to the deadline check
      }
    }
    if (Date.now() > deadline) throw new Error("no save bar");
    await new Promise((r) => setTimeout(r, 100));
  }
}

async function hasBar(page: Page): Promise<boolean> {
  return page.evaluate(() => document.querySelector("[data-pvault-save-bar]") !== null);
}

/** Waits past the bar's 500 ms visibility gate, then clicks. */
async function clickInBar(f: Frame, testid: string): Promise<void> {
  await new Promise((r) => setTimeout(r, 800));
  await f.getByTestId(testid).click();
}

async function waitBarGone(page: Page): Promise<void> {
  await page.waitForFunction(() => document.querySelector("[data-pvault-save-bar]") === null, undefined, { timeout: 15_000 });
}

async function login(v: Vault, host: string, user: string, pw: string, path = "/login"): Promise<Page> {
  const page = await v.openSite("https", host, path);
  await page.locator('input[type="email"]').fill(user);
  await page.locator('input[type="password"]').fill(pw);
  await Promise.all([page.waitForURL(/\/(done|csp-done)$/, { timeout: 30_000 }), page.getByRole("button", { name: "Sign in" }).click()]);
  return page;
}

async function searchFinds(v: Vault, query: string, text: string): Promise<boolean> {
  const popup = await v.openPopup();
  try {
    await popup.locator('main[data-state="unlocked"]').waitFor({ timeout: 15_000 });
    await popup.getByTestId("search").fill(query);
    await popup.waitForTimeout(500);
    const t = (await popup.locator('section[aria-label="Search results"]').textContent()) ?? "";
    return t.includes(text);
  } finally {
    await popup.close();
  }
}

describe("save/update prompt (real server)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: HOSTS,
      routes: {
        "/done": DONE,
        "/change": html(CHANGE_PAGE),
        "/signup": html(SIGNUP_PAGE),
        "/spa": html(SPA_PAGE),
        "/api/login": html("ok"),
        "/csp": cspLogin,
        "/csp-done": cspDone,
        "/slow": html(LOGIN_PAGE.replace('action="/done"', 'action="/slow-done"')),
        "/slow-done": slowDone(6_000),
        "/xsite": xsite,
      },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("new account → bar → Save → stored for exactly that host", async () => {
    const page = await login(v, "new.example.test", "newbie@example.test", "synthetic-New-acct-1");
    const bar = await barFrame(page);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "new");
    assert.equal(await bar.getByTestId("host").textContent(), "new.example.test");
    assert.equal(await bar.getByTestId("username").textContent(), "newbie@example.test");
    await clickInBar(bar, "save");
    await waitBarGone(page);
    await page.close();
    assert.ok(await searchFinds(v, "new.example.test", "newbie@example.test"));

    // Same login again: same → no bar.
    const again = await login(v, "new.example.test", "newbie@example.test", "synthetic-New-acct-1");
    await again.waitForTimeout(3_000);
    assert.equal(await hasBar(again), false);
    await again.close();

    // D7 exact host: a sibling host is a different site.
    const sib = await login(v, "sub.new.example.test", "newbie@example.test", "synthetic-New-acct-1");
    const sbar = await barFrame(sib);
    assert.equal(await sbar.getByTestId("message").getAttribute("data-action"), "new");
    await clickInBar(sbar, "not-now");
    await waitBarGone(sib);
    await sib.close();
  });

  it("change password on a seeded site → Update → the new password is stored", async () => {
    const page = await v.openSite("https", "login.example.test", "/change");
    await page.locator('input[name="current"]').fill("synthetic-Kq7!vRw2-pass");
    await page.locator('input[name="new"]').fill("synthetic-Changed-5t9");
    await page.locator('input[name="confirm"]').fill("synthetic-Changed-5t9");
    await Promise.all([page.waitForURL(/\/done$/), page.getByRole("button", { name: "Change" }).click()]);
    const bar = await barFrame(page);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "update");
    assert.equal(await bar.getByTestId("username").textContent(), "alice@example.test");
    await clickInBar(bar, "update");
    await waitBarGone(page);
    await page.close();
    // The stored password is now the new one: logging in with it is "same" (no bar) …
    const same = await login(v, "login.example.test", "alice@example.test", "synthetic-Changed-5t9");
    await same.waitForTimeout(3_000);
    assert.equal(await hasBar(same), false);
    await same.close();
    // … and with the old one it's an update again.
    const old = await login(v, "login.example.test", "alice@example.test", "synthetic-Kq7!vRw2-pass");
    const obar = await barFrame(old);
    assert.equal(await obar.getByTestId("message").getAttribute("data-action"), "update");
    await clickInBar(obar, "not-now");
    await old.close();
  });

  it("a fetch-driven login shows the bar on the same page", async () => {
    const page = await v.openSite("https", "spa.example.test", "/spa");
    await page.locator("#u").fill("spa-user");
    await page.locator("#p").fill("synthetic-Spa-2w4");
    await page.locator("#go").click();
    const bar = await barFrame(page);
    assert.equal(await bar.getByTestId("username").textContent(), "spa-user");
    await clickInBar(bar, "not-now");
    await waitBarGone(page);
    await page.close();
  });

  // C3 as amended (F1, orchestrator 2026-11-19, D68): while locked no offscreen document holds keys,
  // a session or a pending save; a fresh keyless document may exist for the classifier only (P4A-3
  // forbids lock-dependent field types).
  it("C3: locked at capture: nothing kept, no bar, the key-holding document gone; nothing pending after unlock", async () => {
    const keyed = await v.offscreenDocs();
    assert.equal(keyed.length, 1, "unlocked: the document holding the keys");
    await v.lock();
    let unlocked = false;
    try {
      const page = await login(v, "new.example.test", "locked-user@example.test", "synthetic-Locked-6y1");
      await page.waitForTimeout(3_000);
      assert.equal(await hasBar(page), false, "no 'locked' bar tells the page the vault is locked (P4A-3)");
      const docs = await v.offscreenDocs();
      assert.ok(docs.every((d) => !keyed.includes(d)), "the lock closed the document that held the keys");
      assert.ok(docs.length <= 1, "at most one fresh document, for the classifier");
      if (docs.length === 1) {
        assert.deepEqual(await v.offscreenProbe(), { pending: 0, vault: "locked" }, "keyless: no session, nothing stashed");
      }
      await v.unlock();
      unlocked = true;
      const popup = await v.openPopup(page);
      try {
        await popup.locator('main[data-state="unlocked"]').waitFor({ timeout: 15_000 });
        await popup.waitForTimeout(1_000);
        assert.equal(await popup.getByTestId("pending-save-commit").count(), 0);
      } finally {
        await popup.close();
      }
      await page.close();
    } finally {
      if (!unlocked) await v.unlock();
    }
  });

  it("P4A-3: a login posted to another site shows no bar there; the popup has it", async () => {
    const page = await v.openSite("https", "new.example.test", "/xsite");
    await page.locator('input[type="email"]').fill("xsite-user@example.test");
    await page.locator('input[type="password"]').fill("synthetic-Xsite-8u8");
    await Promise.all([page.waitForURL(/spa\.example\.test.*\/done$/, { timeout: 30_000 }), page.getByRole("button", { name: "Sign in" }).click()]);
    await page.waitForTimeout(3_000);
    assert.equal(await hasBar(page), false, "spa.example.test isn't told about a login on new.example.test");
    const popup = await v.openPopup(page);
    try {
      const box = popup.getByTestId("pending-save");
      await box.locator('[data-action="new"]').waitFor({ timeout: 15_000 });
      assert.match((await box.textContent()) ?? "", /xsite-user@example\.test on new\.example\.test/);
      await popup.getByTestId("pending-save-dismiss").click();
    } finally {
      await popup.close();
    }
    await page.close();
  });

  it("a lock between capture and bar drops the pending save", async () => {
    const page = await v.openSite("https", "slow.example.test", "/slow");
    try {
      await page.locator('input[type="email"]').fill("slow-user@example.test");
      await page.locator('input[type="password"]').fill("synthetic-Slow-1a1");
      const nav = page.waitForURL(/\/slow-done$/, { timeout: 30_000 });
      // Enter in the password field (a trusted key press, P4A-2); returns at once, unlike a click that
      // would wait for the 6 s navigation.
      await page.keyboard.press("Enter");
      await page.waitForTimeout(300);
      await v.lock();
      await nav;
      await page.waitForTimeout(3_000);
      assert.equal(await hasBar(page), false);
    } finally {
      await page.close();
      await v.unlock();
    }
  });

  it("page CSP frame-src 'none' (measured); the popup offers the save either way", async () => {
    const page = await login(v, "csp.example.test", "csp-user@example.test", "synthetic-Csp-4r4", "/csp");
    let barShown = false;
    try {
      await barFrame(page, 6_000);
      barShown = true;
    } catch {
      barShown = false;
    }
    console.log(`measurement: save bar iframe under page CSP frame-src 'none': ${barShown ? "shown" : "blocked"}`);
    const popup = await v.openPopup(page);
    try {
      const box = popup.getByTestId("pending-save");
      await box.locator('[data-action="new"]').waitFor({ timeout: 15_000 });
      assert.match((await box.textContent()) ?? "", /csp-user@example\.test on csp\.example\.test/);
      await popup.getByTestId("pending-save-commit").click();
      await box.getByText("Saved.").waitFor({ timeout: 15_000 });
    } finally {
      await popup.close();
    }
    if (barShown) await waitBarGone(page);
    await page.close();
  });

  it("generator: copy, fill into the page, then Save with the generated password", async () => {
    const page = await v.openSite("https", "gen.example.test", "/signup");
    await page.locator('input[name="user"]').fill("gen-user@example.test");
    await page.locator('input[name="pw"]').focus();
    const popup = await v.openPopup(page);
    let generated = "";
    try {
      // Design v3: the footer's "Generate" (Alt+G) opens the generator screen.
      await popup.getByTestId("footer-generate").click();
      const out = popup.getByTestId("gen-value");
      await popup.waitForFunction(() => (document.querySelector("[data-testid=gen-value]")?.textContent ?? "").length >= 12);
      generated = (await out.textContent()) ?? "";
      assert.equal(generated.length, 24, "the core's default length");
      await popup.getByTestId("gen-copy").click();
      await popup.getByTestId("gen-note").getByText(/^Password copied · clears in \d+ s$/).waitFor({ timeout: 10_000 });
      await popup.getByTestId("gen-fill").click();
      await popup.getByTestId("gen-note").getByText("Filled. Submit the form to save it.").waitFor({ timeout: 10_000 });
    } finally {
      await popup.close();
    }
    assert.equal(await page.locator('input[name="pw"]').inputValue(), generated);
    assert.equal(await page.locator('input[name="pw2"]').inputValue(), generated);
    // The popup now offers the generated password as a pending save for this tab.
    const p2 = await v.openPopup(page);
    try {
      const box = p2.getByTestId("pending-save");
      await box.locator('[data-action="new"]').waitFor({ timeout: 15_000 });
      assert.match((await box.textContent()) ?? "", /generated password/);
    } finally {
      await p2.close();
    }
    await page.bringToFront();
    await Promise.all([page.waitForURL(/\/done$/), page.getByRole("button", { name: "Create account" }).click()]);
    const bar = await barFrame(page);
    assert.equal(await bar.getByTestId("username").textContent(), "gen-user@example.test");
    await clickInBar(bar, "save");
    await waitBarGone(page);
    await page.close();
    // Logging in with the generated password is now "same".
    const same = await login(v, "gen.example.test", "gen-user@example.test", generated);
    await same.waitForTimeout(3_000);
    assert.equal(await hasBar(same), false);
    await same.close();
  });

  it("D115: a login submitted while locked is announced after the unlock, without its password; Dismiss ends it", async () => {
    await v.lock();
    let unlocked = false;
    try {
      const page = await login(v, "missed.example.test", "missed-user@example.test", "synthetic-Missed-3p3");
      // A site with a saved login: a plain sign-in there isn't worth a word.
      const known = await login(v, "new.example.test", "newbie@example.test", "synthetic-New-acct-1");
      await page.waitForTimeout(1_000);
      assert.equal(await hasBar(page), false, "the page learns nothing (P4A-3)");
      await v.unlock();
      unlocked = true;
      const popup = await v.openPopup(page);
      const row = popup.getByTestId("missed-login");
      await row.first().waitFor({ timeout: 15_000 });
      assert.equal(await row.count(), 1);
      const text = (await row.textContent()) ?? "";
      assert.match(text, /missed\.example\.test/);
      assert.doesNotMatch(text, /missed-user|synthetic/);
      await popup.getByTestId("missed-dismiss").click();
      await row.waitFor({ state: "detached", timeout: 10_000 });
      await popup.close();
      const again = await v.openPopup(page);
      await again.locator('main[data-state="unlocked"]').waitFor({ timeout: 15_000 });
      await again.waitForTimeout(800);
      assert.equal(await again.getByTestId("missed-login").count(), 0);
      await again.close();
      await page.close();
      await known.close();
    } finally {
      if (!unlocked) await v.unlock();
    }
  });

  it("D115 'Never here': no bar on that host any more; 'Offer again' in the popup brings it back", async () => {
    const page = await login(v, "never.example.test", "never-user@example.test", "synthetic-Never-5n5");
    await clickInBar(await barFrame(page), "never-here");
    await waitBarGone(page);
    await page.close();
    const second = await login(v, "never.example.test", "never-user@example.test", "synthetic-Never-5n5");
    await second.waitForTimeout(3_000);
    assert.equal(await hasBar(second), false);
    const popup = await v.openPopup(second);
    await popup.getByTestId("never-undo").click({ timeout: 15_000 });
    await popup.getByTestId("never-undo").waitFor({ state: "detached", timeout: 15_000 });
    await popup.close();
    await second.close();
    const third = await login(v, "never.example.test", "never-user@example.test", "synthetic-Never-5n5");
    await clickInBar(await barFrame(third), "not-now");
    await waitBarGone(third);
    await third.close();
  });

  it("D115 'Save as new': a second login next to the saved one, whose password stays", async () => {
    const page = await login(v, "new.example.test", "newbie@example.test", "synthetic-Second-9s9");
    const bar = await barFrame(page);
    assert.equal(await bar.getByTestId("message").getAttribute("data-action"), "update");
    await clickInBar(bar, "save-new");
    await waitBarGone(page);
    await page.close();
    const popup = await v.openPopup();
    await popup.getByTestId("search").fill("newbie@example.test");
    await popup.getByTestId("result").nth(1).waitFor({ timeout: 15_000 });
    assert.equal(await popup.getByTestId("result").count(), 2);
    await popup.close();
    // Both passwords are stored: signing in with either is "same".
    for (const pw of ["synthetic-New-acct-1", "synthetic-Second-9s9"]) {
      const p = await login(v, "new.example.test", "newbie@example.test", pw);
      await p.waitForTimeout(3_000);
      assert.equal(await hasBar(p), false, "already saved");
      await p.close();
    }
  });
});
