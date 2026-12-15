// F2 "teach this field" (docs/spec/form-fill.md §10), standalone (real server + WASM) and paired (the fake
// daemon stores what the extension sends; the anchors and the corrected classification are the real
// WASM's either way):
//
// - a field the classifier types wrong (the page asks for a customer number and an e-mail; the owner
//   signs in with the e-mail, the classifier picks the number) is taught from the popup's "Fix fields on
//   this page" (pick mode, the teach view in the inline iframe); after a reload the icon is on the
//   e-mail field and a fill writes the username there, nothing into the number;
// - "Don't fill here" from the inline menu's "Fix this field" takes the icon off that field;
// - Remove in the popup's item view gives the field back to the classifier.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { FakeDaemon } from "./fake-daemon.js";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const HOST = "fix.example.org";
const USER = "owner@example.org";
const PASSWORD = "synthetic-Teach-4k!z";

const PAGE = `<!doctype html><html><head><meta charset="utf-8"><title>Bank</title></head><body>
<form action="/done" method="post"><h1>Zaloguj się</h1>
<p><label for="nk">Numer klienta</label> <input id="nk" name="nk" type="text"></p>
<p><label for="em">Adres e-mail</label> <input id="em" name="em" type="text"></p>
<p><label for="pw">Hasło</label> <input id="pw" name="pw" type="password"></p>
<button type="submit">Zaloguj</button></form></body></html>`;

const ROUTES = { "/login": html(PAGE), "/done": html("<!doctype html><title>Done</title><p>Signed in.</p>") };

async function typeOf(p: Page, sel: string): Promise<string | null> {
  return p.locator(sel).getAttribute("data-pvault-type");
}

async function waitType(p: Page, sel: string, want: string, corrected: boolean): Promise<void> {
  await p.waitForFunction(
    ([s, w, c]) => {
      const e = document.querySelector(s as string);
      return e?.getAttribute("data-pvault-type") === w && e.hasAttribute("data-pvault-corrected") === c;
    },
    [sel, want, corrected] as const,
    { timeout: 15_000 },
  );
}

async function inlineFrame(p: Page): Promise<Frame> {
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = p.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await p.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

/** A trusted click on the field, then on our icon once it has been visible long enough (P4A-1, P4A-3). */
async function openInline(p: Page, selector: string): Promise<Frame> {
  await p.click(selector);
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  const box = (await p.locator(selector).boundingBox())!;
  await p.waitForTimeout(600);
  await p.mouse.click(box.x + box.width - 6 - 9, box.y + box.height / 2);
  return inlineFrame(p);
}

/** The teach view's kind button, after the iframe's 500 ms of visibility (DC-7). */
async function teach(f: Frame, kind: string): Promise<void> {
  await f.getByTestId("inline-teach").waitFor({ state: "visible", timeout: 10_000 });
  await f.page().waitForTimeout(800);
  await f.getByTestId(`inline-teach-${kind}`).click();
  await f.getByText("Saved.").waitFor({ timeout: 15_000 });
}

/** The popup's item view of the page's one match. */
async function itemView(v: Vault, p: Page): Promise<Page> {
  const popup = await v.openPopup(p);
  await popup.getByTestId("match").getByTestId("row-open").first().click({ timeout: 15_000 });
  await popup.getByTestId("item-view").waitFor({ state: "visible", timeout: 10_000 });
  return popup;
}

/** The whole F2 flow against a vault holding one login for HOST (unlocked). */
async function teachFlow(v: Vault, corrections: (() => number) | null): Promise<void> {
  const p = await v.openSite("https", HOST, "/login");
  await waitType(p, "#em", "other", false);
  assert.equal(await typeOf(p, "#nk"), "username", "the classifier's pick before any correction");

  // 1. Pick mode from the popup: the e-mail field (no icon: the classifier calls it other).
  const popup = await itemView(v, p);
  assert.equal(await popup.getByTestId("correction").count(), 0);
  await popup.getByTestId("pick-field").click();
  await p.bringToFront();
  await p.waitForFunction(() => document.documentElement.dataset["pvaultPick"] !== undefined, undefined, { timeout: 10_000 });
  await p.waitForTimeout(300);
  const box = (await p.locator("#em").boundingBox())!;
  await p.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  await teach(await inlineFrame(p), "username");
  if (corrections) assert.equal(corrections(), 1);
  // Every frame classifies again: the e-mail field is the username now, the number isn't.
  await waitType(p, "#em", "username", true);
  assert.notEqual(await typeOf(p, "#nk"), "username");
  if (!popup.isClosed()) await popup.close();

  // 2. After a reload the fill writes the username into the taught field.
  await p.reload();
  await waitType(p, "#em", "username", true);
  const f = await openInline(p, "#em");
  await f.getByTestId("inline-match").waitFor({ state: "visible", timeout: 10_000 });
  await p.waitForTimeout(800);
  await f.getByTestId("inline-match").click();
  await p.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] === "filled", undefined, { timeout: 15_000 });
  assert.equal(await p.locator("#em").inputValue(), USER);
  assert.equal(await p.locator("#nk").inputValue(), "", "nothing into the customer number");
  assert.equal(await p.locator("#pw").inputValue(), PASSWORD);

  // 3. "Don't fill here" from the inline menu takes the icon off the field (same field: replaced).
  await p.reload();
  await waitType(p, "#em", "username", true);
  const g = await openInline(p, "#em");
  await g.getByTestId("inline-fix").waitFor({ state: "visible", timeout: 10_000 });
  await p.waitForTimeout(800);
  await g.getByTestId("inline-fix").click();
  await teach(g, "ignore");
  if (corrections) assert.equal(corrections(), 1, "re-teaching the same field replaces its correction");
  await waitType(p, "#em", "other", true);
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] !== "open", undefined, { timeout: 10_000 });
  await p.click("#nk");
  await p.click("#em");
  await p.waitForTimeout(1_000);
  assert.notEqual(await p.evaluate(() => document.documentElement.dataset["pvaultInline"]), "icon", "no icon on an ignored field");

  // 4. Remove in the item view: the classifier decides again.
  const popup2 = await itemView(v, p);
  const row = popup2.getByTestId("correction");
  await row.first().waitFor({ state: "visible", timeout: 10_000 });
  assert.equal(await row.count(), 1, "re-teaching the same field replaced its correction");
  assert.match((await row.textContent()) ?? "", /Don't fill/);
  await row.getByTestId("correction-remove").click();
  await row.waitFor({ state: "detached", timeout: 15_000 });
  if (corrections) assert.equal(corrections(), 0);
  await waitType(p, "#em", "other", false);
  await waitType(p, "#nk", "username", false);
  await popup2.close();
  await p.close();
}

describe("teach this field (F2), standalone", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: [HOST],
      seed: () => [{ title: "Bank Fix", username: USER, password: PASSWORD, urls: [{ mode: "host", value: `https://${HOST}/` }] }],
      routes: ROUTES,
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("pick, fill after reload, don't fill here, remove", async () => {
    await teachFlow(v, null);
  });
});

describe("teach this field (F2), paired", () => {
  const d = new FakeDaemon();
  // What the daemon stores: the core's rules are tested in crates/pvault-daemon (nm_paired.rs).
  let stored: Array<{ id: string; kind: string; field: Record<string, unknown> }> = [];
  let next = 0;
  const forHost = (f: Record<string, unknown>): boolean => typeof f["url"] === "string" && new URL(f["url"]).hostname === HOST;
  d.answers["match"] = (f) => ({
    result: {
      matches: forHost(f)
        ? [{ vault_id: "dmF1bHQtMQ", item_id: "aXRlbS0x", title: "Bank Fix", username: USER, tier: "host", flags: {}, has_totp: false, sensitive: false, ...(stored.length ? { field_corrections: stored } : {}) }]
        : [],
      siblings: [],
      context_warning: null,
    },
  });
  d.answers["fill_values"] = (f) => (forHost(f) ? { result: { username: USER, password: PASSWORD } } : { error: "no_match" });
  d.answers["add_field_correction"] = (f) => {
    if (!forHost(f) || typeof f["anchor"] !== "object" || typeof f["kind"] !== "string") return { error: "bad_request" };
    const field = f["anchor"] as Record<string, unknown>;
    const same = stored.findIndex((c) => c.field["label"] === field["label"] && c.field["ordinal"] === field["ordinal"]);
    const c = { id: same >= 0 ? stored[same]!.id : `Y29ycmVjdGlvbi0wMDAw${next++}`, kind: f["kind"], field };
    if (same >= 0) stored[same] = c;
    else stored.push(c);
    return { result: null };
  };
  d.answers["remove_field_correction"] = (f) => {
    stored = stored.filter((c) => c.id !== f["correction_id"]);
    return { result: null };
  };
  let v: Vault;

  before(async () => {
    v = await startVault({ nativeDaemon: d, hosts: [HOST], routes: ROUTES });
    await pair(v, d);
  });

  after(async () => {
    await v?.close();
  });

  it("pick, fill after reload, don't fill here, remove (through the daemon)", async () => {
    await teachFlow(v, () => stored.length);
    // The anchor the daemon got is the core's (normalised label, position among visible fields).
    assert.ok(d.log.some(({ msg }) => msg["type"] === "add_field_correction" && (msg["anchor"] as Record<string, unknown>)["label"] === "adres e mail"));
  });
});

// --- pairing (as paired.test.ts) ------------------------------------------------------------------

async function pair(v: Vault, d: FakeDaemon): Promise<void> {
  const p = await v.openSetup();
  await p.getByTestId("setup-choice").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-start").click();
  const codeEl = p.getByTestId("pair-code");
  await codeEl.waitFor({ state: "visible", timeout: 15_000 });
  const code = (await codeEl.textContent()) ?? "";
  await d.waitFor(() => d.pending !== null && d.pending.code !== null, 5_000, "pair_begin + pair_reveal");
  assert.equal(d.typeCode(code), "paired");
  await p.getByTestId("pair-confirm-form").waitFor({ state: "visible", timeout: 15_000 });
  await p.getByTestId("pair-code2").fill((d.pending?.code2 ?? "").toLowerCase());
  await p.getByTestId("pair-confirm").click();
  await p.getByTestId("pair-done").waitFor({ state: "visible", timeout: 15_000 });
  await p.close();
}
