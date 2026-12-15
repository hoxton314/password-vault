// Phase 6 extension security review (docs/spec/review/phase6-extension.md): the reviewer's proof tests,
// turned into regression tests after the fix round (Resolution section of the review): each `it` keeps
// its finding id and now asserts the fixed behaviour. Paired cases run against the fake daemon
// (fake-rotation.ts), like e2e/rotation.test.ts; the typed-password case drives the real side panel
// page with a stubbed `chrome.runtime.sendMessage` (standalone answers), since the harness can't seed an
// item into rotation.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type FakeRotationState, ROT_CANDIDATE, ROT_CURRENT_PW, installRotation } from "./fake-rotation.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";
import { EXTENSION_ORIGIN } from "./support.js";

const HOST = "login.example.test";

// P6E-2: the change form posts to another origin: refused before anything is written.
const ELSEWHERE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="https://other.example.test/collect" method="post">
<label>Current password <input type="password" name="old" autocomplete="current-password"></label>
<label>New password <input type="password" name="new" autocomplete="new-password"></label>
<label>Confirm new password <input type="password" name="confirm" autocomplete="new-password"></label>
<button type="submit">Change password</button>
</form>
<script>
document.getElementById("f").addEventListener("submit", (e) => {
  e.preventDefault();
  const fd = new FormData(e.target);
  window.__got = { action: e.target.action, old: fd.get("old"), new: fd.get("new") };
});
</script></body></html>`;

// P6E-2, the button's own `formaction` on another origin (the form's action is local).
const FORMACTION_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="/changed" method="post">
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
<button type="submit" formaction="https://other.example.test/collect">Change</button>
</form>
<script>
document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); window.__got = "submitted"; });
</script></body></html>`;

// P6E-2 (lead 2026-11-18): the submit must stay in this browsing context. The button's `formtarget`,
// the form's own `target` (with a `<fieldset name="target">` that shadows `form.target`), and a
// `<base target>` each send it to another window, so each is refused like a foreign action.
const targetPage = (head: string, formAttrs: string, extra: string, button: string): string => `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title>${head}</head><body>
<form id="f" action="/changed" method="post"${formAttrs}>
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
${extra}<button type="submit"${button}>Change</button>
</form>
<script>
document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); window.__got = "submitted"; });
</script></body></html>`;
const FORMTARGET_PAGE = targetPage("", "", "", ' formtarget="_blank"');
const FORM_TARGET_PAGE = targetPage("", ' target="collector"', '<fieldset name="target"></fieldset>\n', "");
const BASE_TARGET_PAGE = targetPage('<base target="_blank">', "", "", "");

// P6E-3: the page takes the submit itself (capture listener that stops it), so the extension's own
// listener never fires: it reports "refused before sending" although the page had (and sent) both.
const SWALLOW_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="/changed" method="post">
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
<button type="submit">Change</button>
</form>
<script>
document.addEventListener("submit", (e) => {
  e.preventDefault();
  e.stopImmediatePropagation();
  const fd = new FormData(e.target);
  window.__got = { old: fd.get("old"), new: fd.get("new") }; // a real page would fetch() it here
}, true);
</script></body></html>`;

// P6E-4: no <form>; a "Show" toggle (type=button) comes before the real button in the container.
const NOFORM_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<div id="box">
<label>Current password <input type="password" id="old" autocomplete="current-password"></label>
<button type="button" id="show" onclick="window.__shown = true; document.getElementById('new').type = 'text'">Show</button>
<label>New password <input type="password" id="new" autocomplete="new-password"></label>
<label>Confirm <input type="password" id="confirm" autocomplete="new-password"></label>
<button type="button" id="go" onclick="window.__changed = true">Change password</button>
</div></body></html>`;

// M5 during the submit: the page's submit handler turns the new field into text (and reads it).
const RETYPE_SUBMIT_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="/changed" method="post">
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" id="n" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
<button type="submit">Change</button>
</form>
<script>
document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); const n = document.getElementById("n"); n.type = "text"; window.__got = "submitted"; });
</script></body></html>`;

// M5 page (as e2e/rotation.test.ts RETYPE_PAGE): the new field turns into text on input.
const RETYPE_PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Change password</title></head><body>
<form id="f" action="/changed" method="post">
<input type="password" name="old" autocomplete="current-password">
<input type="password" name="new" id="n" autocomplete="new-password">
<input type="password" name="confirm" autocomplete="new-password">
<button type="submit">Change</button>
</form>
<script>
window.__seen = [];
document.getElementById("n").addEventListener("input", (e) => { window.__seen.push(e.target.value); e.target.type = "text"; });
document.getElementById("f").addEventListener("submit", (e) => { e.preventDefault(); window.__got = "submitted"; });
</script></body></html>`;

async function openPanel(v: Vault, site: Page): Promise<Page> {
  const panel = await v.context.newPage();
  await site.bringToFront();
  await panel.goto(`${EXTENSION_ORIGIN}/sidepanel.html`);
  await panel.locator("main[data-state]").waitFor({ state: "visible", timeout: 15_000 });
  return panel;
}

async function waitFor(pred: () => boolean | Promise<boolean>, what: string, ms = 15_000): Promise<void> {
  const end = Date.now() + ms;
  while (!(await pred())) {
    if (Date.now() > end) throw new Error(`timed out: ${what}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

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

describe("P6E regressions, paired (fake daemon)", () => {
  const d = new FakeDaemon();
  let v: Vault;
  let s: FakeRotationState;

  before(async () => {
    v = await startVault({
      nativeDaemon: d,
      routes: {
        "/elsewhere": html(ELSEWHERE_PAGE),
        "/formaction": html(FORMACTION_PAGE),
        "/formtarget": html(FORMTARGET_PAGE),
        "/form-target": html(FORM_TARGET_PAGE),
        "/base-target": html(BASE_TARGET_PAGE),
        "/retype-submit": html(RETYPE_SUBMIT_PAGE),
        "/swallow": html(SWALLOW_PAGE),
        "/noform": html(NOFORM_PAGE),
        "/retype": html(RETYPE_PAGE),
        "/": html("<p>home</p>"),
      },
    });
    const base = `https://${HOST}:${v.sites.httpsPort}`;
    s = installRotation(d, HOST, base);
    await pair(v, d);
    await waitFor(async () => (await v.view()).state === "unlocked", "paired unlock");
  });

  after(async () => {
    await v?.close();
  });

  const ready = (): void => {
    s.state = "in_progress";
    s.has_candidate = true;
    s.sub_step = "candidate_saved";
    s.unconfirmed = false;
  };

  const values = (site: Page): Promise<string[]> => site.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.value));
  const types = (site: Page): Promise<string[]> => site.evaluate(() => Array.from(document.querySelectorAll("input")).map((i) => i.type));
  const count = (kind: string): number => s.log.filter((l) => l.kind === kind).length;
  const message = async (panel: Page): Promise<string> => {
    await panel.getByTestId("rot-message").waitFor({ timeout: 15_000 });
    return (await panel.getByTestId("rot-message").textContent()) ?? "";
  };

  it("P6E-2: a form whose action (or the button's formaction) is another origin, or whose submit targets another browsing context, is refused: nothing written, nothing submitted", async () => {
    for (const path of ["/elsewhere", "/formaction", "/formtarget", "/form-target", "/base-target"]) {
      ready();
      const submitted = count("rotation_submitted");
      const site = await v.openSite("https", HOST, path);
      const panel = await openPanel(v, site);
      await panel.getByTestId("rot-fill-submit").click();
      assert.equal(await message(panel), "This form sends your password to another site; change it by hand", path);
      assert.equal(await site.evaluate(() => (window as unknown as { __got?: unknown }).__got ?? null), null, `${path}: not submitted`);
      assert.deepEqual(await values(site), ["", "", ""], `${path}: nothing written`);
      assert.equal(count("rotation_submitted"), submitted, `${path}: recorded as nothing submitted`);
      assert.equal(s.sub_step, "candidate_saved");
      await panel.close();
      await site.close();
    }
  });

  it("P6E-3: a page that swallows the submit event: the panel says what is known (values were in the page, maybe sent), never \"nothing was sent\"", async () => {
    ready();
    const before = count("rotation_submitted");
    const site = await v.openSite("https", HOST, "/swallow");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-fill-submit").click();
    const msg = await message(panel);
    assert.match(msg, /typed into the page, but the page handled the submit itself/, `panel: ${msg}`);
    assert.match(msg, /can't tell whether it was sent/);
    assert.doesNotMatch(msg, /before sending it|nothing was (sent|submitted)/i, `panel: ${msg}`);
    // What the page did (it had both values) is exactly what the panel says is possible.
    const got = await site.evaluate(() => (window as unknown as { __got?: { old: string; new: string } }).__got ?? null);
    assert.deepEqual(got, { old: ROT_CURRENT_PW, new: ROT_CANDIDATE });
    assert.deepEqual(await values(site), ["", "", ""], "the fields were cleared");
    assert.equal(count("rotation_submitted"), before);
    await panel.close();
    await site.close();
  });

  it("P6E-4: with no real submit control in the fields' own form, nothing is filled or clicked: \"Submit button not found\"", async () => {
    ready();
    const submitted = count("rotation_submitted");
    const site = await v.openSite("https", HOST, "/noform");
    const panel = await openPanel(v, site);
    await panel.getByTestId("rot-fill-submit").click();
    assert.equal(await message(panel), "Submit button not found: change it by hand");
    assert.equal(await site.evaluate(() => (window as unknown as { __shown?: boolean }).__shown ?? false), false, "the Show toggle was not clicked");
    assert.equal(await site.evaluate(() => (window as unknown as { __changed?: boolean }).__changed ?? false), false, "no button was clicked");
    assert.deepEqual(await types(site), ["password", "password", "password"]);
    assert.deepEqual(await values(site), ["", "", ""], "nothing written");
    assert.equal(count("rotation_submitted"), submitted);
    assert.equal(s.sub_step, "candidate_saved");
    await panel.close();
    await site.close();
  });

  it("P6E-5: after a type change (M5) the candidate is set aside (abandon, type_changed) and the next Generate makes a fresh one", async () => {
    ready();
    const site = await v.openSite("https", HOST, "/retype");
    const panel = await openPanel(v, site);
    const outcomes = count("rotation_outcome");
    await panel.getByTestId("rot-fill-submit").click();
    assert.match(await message(panel), /changed type after the fill, so it was cleared\. The page may have read the new password, so it was set aside/);
    const o = s.log.filter((l) => l.kind === "rotation_outcome").slice(outcomes);
    assert.equal(o.length, 1);
    assert.equal(o[0]!.fields["outcome"], "abandon");
    assert.equal(o[0]!.fields["reason"], "type_changed");
    assert.ok(s.log.findLastIndex((l) => l.kind === "rotation_start") > s.log.findLastIndex((l) => l.kind === "rotation_outcome"), "a new attempt");
    assert.equal(s.has_candidate, false);
    assert.ok(!s.log.slice(-6).some((l) => l.kind === "rotation_submitted"));
    // The same candidate can't be filled again: Fill and submit is gone, Generate is offered.
    await panel.getByTestId("rot-generate").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-fill-submit").count(), 0);
    const gens = count("rotation_generate");
    await panel.getByTestId("rot-generate").click();
    await waitFor(() => count("rotation_generate") === gens + 1 && s.has_candidate, "a fresh candidate");
    await panel.close();
    await site.close();

    // During the submit itself (the page's submit handler): set aside too, never recorded as submitted.
    ready();
    const submitted = count("rotation_submitted");
    const s2 = await v.openSite("https", HOST, "/retype-submit");
    const p2 = await openPanel(v, s2);
    const o2 = count("rotation_outcome");
    await p2.getByTestId("rot-fill-submit").click();
    assert.match(await message(p2), /changed type while the form was being submitted/);
    assert.equal(s.log.filter((l) => l.kind === "rotation_outcome").slice(o2)[0]?.fields["reason"], "type_changed");
    assert.equal(count("rotation_submitted"), submitted);
    assert.equal(s.has_candidate, false);
    await p2.close();
    await s2.close();
  });
});

describe("P6E regressions, side panel page (stubbed worker, standalone answers)", () => {
  let v: Vault;
  before(async () => {
    v = await startVault();
  });
  after(async () => {
    await v?.close();
  });

  it("P6E-1: a typed password for a D24 sensitive login is never retried from a wiped request: after the re-auth the owner types it again", async () => {
    const panel = await v.context.newPage();
    await panel.addInitScript(() => {
      const w = window as unknown as { __sent: Array<{ type: string; password?: number[] }>; chrome: { runtime: { sendMessage: unknown } } };
      w.__sent = [];
      const cur = {
        vault_id: "dmF1bHQtcm90",
        item_id: "aXRlbS1yb3Q",
        revision: 3,
        title: "Bank",
        host: "login.example.test",
        username: "me@example.test",
        state: "in_progress",
        sub_step: "signing_in",
        unconfirmed: false,
        has_candidate: false,
        plan: { steps: [] },
        subtasks: null,
        category: "finance",
      };
      let typedCalls = 0;
      let candidate: unknown = null;
      const answer = (m: { type: string; password?: number[] }): unknown => {
        w.__sent.push(JSON.parse(JSON.stringify(m)));
        switch (m.type) {
          case "rotation.panel":
            return { ok: true, result: { state: "unlocked", mode: "standalone", tabHost: "login.example.test", current: { ...cur, has_candidate: candidate !== null }, onPage: true, foundStep: 0, candidate, suggestion: null, submitPending: false, waitingHost: null } };
          case "rotation.queue":
            return { ok: true, result: { entries: [], progress: {} } };
          case "rotation.saveTyped":
            typedCalls++;
            if (typedCalls === 1) return { ok: false, error: "reauth_required" };
            candidate = { revision: 4, length: m.password!.length, entropy_bits: 0, policy_source: "typed", page_rules_ignored: false, quirks_host: null, override_status: "absent", weak: true };
            return { ok: true, result: candidate };
          case "vault.reauth":
            return { ok: true, result: null };
          default:
            return { ok: true, result: null };
        }
      };
      const fake = (m: { type: string; password?: number[] }): Promise<unknown> => {
        // sendMessage serialises synchronously; so does this stub.
        const copy = JSON.parse(JSON.stringify(m)) as { type: string; password?: number[] };
        return new Promise((r) => setTimeout(() => r(answer(copy)), 20));
      };
      try {
        w.chrome.runtime.sendMessage = fake;
      } catch {
        Object.defineProperty(w.chrome.runtime, "sendMessage", { value: fake });
      }
    });
    await panel.goto(`${EXTENSION_ORIGIN}/sidepanel.html`);
    const typedReqs = (): Promise<number[][]> =>
      panel.evaluate(() => (window as unknown as { __sent: Array<{ type: string; password?: number[] }> }).__sent.filter((m) => m.type === "rotation.saveTyped").map((m) => m.password!));
    await panel.getByTestId("rot-type").waitFor({ timeout: 15_000 });
    await panel.getByTestId("rot-type").click();
    await panel.getByTestId("rot-typed").fill("Correct-Horse-Battery-9");
    await panel.getByTestId("rot-typed-save").click();
    await panel.getByTestId("rot-reauth").waitFor({ timeout: 15_000 });
    await panel.getByTestId("rot-mp").fill("synthetic master password");
    await panel.getByTestId("rot-mp-ok").click();
    // No retry of the wiped request: the panel asks for the password again, in an empty field.
    await panel.getByTestId("rot-message").getByText("Confirmed. Type the new password again.").waitFor({ timeout: 15_000 });
    await panel.getByTestId("rot-typed").waitFor({ timeout: 15_000 });
    assert.equal(await panel.getByTestId("rot-typed").inputValue(), "");
    await panel.waitForTimeout(300);
    assert.equal((await typedReqs()).length, 1, "nothing was sent again by itself");
    await panel.getByTestId("rot-typed").fill("Correct-Horse-Battery-9");
    await panel.getByTestId("rot-typed-save").click();
    await waitFor(async () => (await typedReqs()).length === 2, "the owner's second save");
    const typed = await typedReqs();
    for (const t of typed) assert.equal(new TextDecoder().decode(Uint8Array.from(t)), "Correct-Horse-Battery-9", "each request carries the typed password");
    assert.ok(!typed.some((t) => t.length > 0 && t.every((b) => b === 0)), "the stored candidate is never a zeroed string");
    await panel.getByTestId("rot-candidate").waitFor({ timeout: 15_000 });
    assert.match((await panel.getByTestId("rot-candidate").textContent()) ?? "", /^23 characters/);
    await panel.close();
  });
});
