// F1 classifier end to end (docs/spec/form-fill.md §8): every fixture page under test/forms/{pl,en}/
// (our own pages reproducing real layouts, never copies of real sites) is loaded in Chromium with the
// dev extension enrolled; the content script extracts the record, the worker relays it to the
// offscreen WASM (pvault-core), and the answer types each field (dev marker `data-pvault-type`).
// Checked against each page's JSON: the same bar as the core's corpus test (≥ 95 % of fields, no
// hidden field classified, no `other` field typed username / current password / code), plus the
// login fields the fill feature reports.

import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { after, before, describe, it } from "node:test";
import { type Vault, startVault } from "./flows.js";
import { html } from "./sites.js";

const FORMS = join(import.meta.dirname, "../../../test/forms");

interface Expect {
  readonly fields: Record<string, { readonly type: string; readonly accept?: readonly string[]; readonly id?: string; readonly id_accept?: string[]; readonly cc?: string; readonly cc_accept?: string[] }>;
}

function fixtures(): Array<{ path: string; html: string; expect: Expect }> {
  const out: Array<{ path: string; html: string; expect: Expect }> = [];
  for (const lang of ["pl", "en"]) {
    for (const f of readdirSync(join(FORMS, lang)).filter((n) => n.endsWith(".html")).sort()) {
      const base = f.replace(/\.html$/, "");
      out.push({
        path: `/forms/${lang}/${base}`,
        html: readFileSync(join(FORMS, lang, f), "utf8"),
        expect: JSON.parse(readFileSync(join(FORMS, lang, `${base}.json`), "utf8")) as Expect,
      });
    }
  }
  return out;
}

describe("form classifier (F1)", () => {
  let v: Vault;
  const pages = fixtures();

  before(async () => {
    v = await startVault({ hosts: ["forms.example.test"], routes: Object.fromEntries(pages.map((p) => [p.path, html(p.html)])) });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("types the fixture pages' fields from what the user sees", async () => {
    let total = 0;
    let correct = 0;
    const misses: string[] = [];
    const violations: string[] = [];
    for (const p of pages) {
      const page = await v.context.newPage();
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.goto(v.sites.url("https", "forms.example.test", p.path));
      // A page with no visible candidate field sends nothing to classify.
      await page
        .waitForFunction(() => document.documentElement.dataset["pvaultClassified"] !== undefined, undefined, { timeout: 10_000 })
        .catch(() => undefined);
      const got = await page.evaluate(() =>
        Array.from(document.querySelectorAll("input[data-fx]")).map((e) => [e.getAttribute("data-fx"), e.getAttribute("data-pvault-type")] as const),
      );
      for (const [fx, type] of got) {
        const e = p.expect.fields[fx ?? ""];
        if (!e || type === null) continue; // not a candidate (checkbox, select, …)
        total++;
        const want = e.type === "hidden" ? "other" : e.type;
        if (type === want || (e.accept ?? []).includes(type)) {
          correct++;
          continue;
        }
        const line = `${p.path}#${fx}: want ${e.type} → got ${type}`;
        misses.push(line);
        if (e.type === "hidden" || (e.type === "other" && ["username", "current_password", "otp"].includes(type))) violations.push(line);
      }
      await page.close();
    }
    const pct = (100 * correct) / Math.max(total, 1);
    console.log(`classifier e2e: ${correct}/${total} = ${pct.toFixed(1)}%`);
    for (const m of misses) console.log(`  miss ${m}`);
    assert.ok(total >= 180, `too few classified fields: ${total}`);
    assert.deepEqual(violations, []);
    assert.ok(pct >= 95, `field accuracy ${pct.toFixed(1)}% < 95%`);
  });

  it("F3: identity types of the fixture pages' fields through the extension (form-fill.md §11.10)", async () => {
    let total = 0;
    let correct = 0;
    const misses: string[] = [];
    const violations: string[] = [];
    const confusion = new Map<string, number>();
    for (const p of pages) {
      const page = await v.context.newPage();
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.goto(v.sites.url("https", "forms.example.test", p.path));
      await page
        .waitForFunction(() => document.documentElement.dataset["pvaultClassified"] !== undefined, undefined, { timeout: 10_000 })
        .catch(() => undefined);
      const got = await page.evaluate(() =>
        Array.from(document.querySelectorAll("[data-fx]")).map((e) => [e.getAttribute("data-fx"), e.getAttribute("data-pvault-rawid"), e.getAttribute("data-pvault-id")] as const),
      );
      for (const [fx, raw, inGroup] of got) {
        const e = p.expect.fields[fx ?? ""];
        if (!e || raw === null) continue; // not classified (not a candidate)
        total++;
        const want = e.type === "hidden" ? "none" : (e.id ?? "none");
        confusion.set(`${want} → ${raw}`, (confusion.get(`${want} → ${raw}`) ?? 0) + 1);
        // Security negatives: a hidden or password/code field never offered for identity fill.
        if (inGroup !== null && (e.type === "hidden" || ["current_password", "new_password", "confirm_password", "otp"].includes(e.type))) violations.push(`${p.path}#${fx}: ${e.type} → ${inGroup}`);
        if (raw === want || (e.id_accept ?? []).includes(raw)) {
          correct++;
          continue;
        }
        misses.push(`${p.path}#${fx}: id want ${want} → got ${raw}`);
      }
      await page.close();
    }
    const pct = (100 * correct) / Math.max(total, 1);
    console.log(`identity types e2e: ${correct}/${total} = ${pct.toFixed(1)}%`);
    for (const m of misses) console.log(`  miss ${m}`);
    for (const [k, n] of [...confusion].filter(([k]) => k.split(" → ")[0] !== k.split(" → ")[1]).sort()) console.log(`  confusion ${k}: ${n}`);
    assert.deepEqual(violations, []);
    assert.ok(total >= 400, `too few classified fields: ${total}`);
    assert.ok(pct >= 95, `identity type accuracy ${pct.toFixed(1)}% < 95%`);
  });

  it("F4: card types of the fixture pages' fields through the extension (form-fill.md §12.10)", async () => {
    let total = 0;
    let correct = 0;
    let cardTotal = 0;
    let cardCorrect = 0;
    const misses: string[] = [];
    const violations: string[] = [];
    for (const p of pages) {
      const page = await v.context.newPage();
      await page.setViewportSize({ width: 1280, height: 900 });
      await page.goto(v.sites.url("https", "forms.example.test", p.path));
      await page
        .waitForFunction(() => document.documentElement.dataset["pvaultClassified"] !== undefined, undefined, { timeout: 10_000 })
        .catch(() => undefined);
      const got = await page.evaluate(() =>
        Array.from(document.querySelectorAll("[data-fx]")).map(
          (e) => [e.getAttribute("data-fx"), e.getAttribute("data-pvault-rawcc"), e.getAttribute("data-pvault-type"), e.getAttribute("data-pvault-rawid")] as const,
        ),
      );
      for (const [fx, raw, type, rawId] of got) {
        const e = p.expect.fields[fx ?? ""];
        if (!e || raw === null) continue;
        total++;
        const want = e.type === "hidden" ? "none" : (e.cc ?? "none");
        const card = want !== "none";
        // Security negatives: no card type on a hidden, login, password, code or identity field; no
        // login or identity type on a card field.
        if (raw !== "none" && !card) violations.push(`${p.path}#${fx}: ${e.type}/${e.id ?? "none"} → ${raw}`);
        if (card && ((type !== null && type !== "other") || (rawId !== null && rawId !== "none"))) violations.push(`${p.path}#${fx}: card field typed ${type} / ${rawId}`);
        const ok = raw === want || (e.cc_accept ?? []).includes(raw);
        if (card) cardTotal++;
        if (ok) {
          correct++;
          if (card) cardCorrect++;
          continue;
        }
        misses.push(`${p.path}#${fx}: cc want ${want} → got ${raw}`);
      }
      await page.close();
    }
    const pct = (100 * correct) / Math.max(total, 1);
    const cardPct = (100 * cardCorrect) / Math.max(cardTotal, 1);
    console.log(`card types e2e: all ${correct}/${total} = ${pct.toFixed(1)}%, card fields ${cardCorrect}/${cardTotal} = ${cardPct.toFixed(1)}%`);
    for (const m of misses) console.log(`  miss ${m}`);
    assert.deepEqual(violations, []);
    assert.ok(cardTotal >= 60, `too few card fields: ${cardTotal}`);
    assert.ok(cardPct >= 95, `card field accuracy ${cardPct.toFixed(1)}% < 95%`);
  });

  it("a Polish bank login offers fill on the visible-label username, not the code-named field", async () => {
    const page = await v.openSite("https", "forms.example.test", "/forms/pl/bank-numer-klienta-tabela");
    await page.waitForFunction(() => document.documentElement.dataset["pvaultClassified"] !== undefined, undefined, { timeout: 10_000 });
    const types = await page.evaluate(() =>
      Object.fromEntries(Array.from(document.querySelectorAll("input[data-fx]")).map((e) => [e.getAttribute("data-fx"), e.getAttribute("data-pvault-type")])),
    );
    const want = JSON.parse(readFileSync(join(FORMS, "pl/bank-numer-klienta-tabela.json"), "utf8")) as Expect;
    for (const [fx, e] of Object.entries(want.fields)) {
      if (e.type === "username" || e.type === "current_password") assert.equal(types[fx], e.type, `field ${fx}`);
    }
    assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultLoginForms"]), "1");
    await page.close();
  });
});
