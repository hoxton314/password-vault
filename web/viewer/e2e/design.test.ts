// Design boards 15.2 S-Web (1440×900) and S-Web-Phone (390×844): renders every board state (Sign-in,
// Sign-in · security key, List, Item view, Session expired) plus the page's own extra states, and checks
// the fonts loaded, no CSP / Trusted Types violation, no inline style, no horizontal overflow.
// `PVAULT_E2E_SHOTS=<dir>` also writes one screenshot per state and size there.

import assert from "node:assert/strict";
import { mkdirSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import type { Page } from "playwright-core";
import { open, openItem, signedIn, start, stop, submit } from "./flows.js";
import type { Session } from "./support.js";

const SHOTS = process.env["PVAULT_E2E_SHOTS"];

async function check(s: Session, name: string, size: string): Promise<void> {
  const page: Page = s.page;
  await page.evaluate(() => document.fonts.ready);
  const fonts = await page.evaluate(() => [...document.fonts].filter((f) => f.status === "loaded").map((f) => `${f.family} ${f.weight}`));
  assert.ok(fonts.some((f) => f.startsWith('"Space Grotesk"') || f.startsWith("Space Grotesk")), `${name}: Space Grotesk loaded (${fonts.join(", ")})`);
  // An empty `style=""` is Chromium's own (autofill on the filled inputs); the page sets none.
  const styled = await page.evaluate(() => [...document.querySelectorAll('[style]:not([style=""])')].map((e) => e.outerHTML.slice(0, 160)));
  assert.deepEqual(styled, [], `${name}: no inline style`);
  const overflow = await page.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth);
  assert.equal(overflow, false, `${name}: no horizontal overflow`);
  // The header has a fixed height (the tabs stick right under it): its content must fit, not wrap.
  const clipped = await page.evaluate(() => {
    const t = document.querySelector<HTMLElement>(".top")!;
    return t.scrollHeight > t.clientHeight || t.scrollWidth > t.clientWidth;
  });
  assert.equal(clipped, false, `${name}: header content fits`);
  assert.deepEqual(s.problems, [], `${name}: no CSP / Trusted Types problem`);
  if (SHOTS) {
    const dir = join(SHOTS, size);
    mkdirSync(dir, { recursive: true });
    await page.screenshot({ path: join(dir, `${name}.png`), fullPage: true });
  }
}

/** The header and the Items | Paste tabs stay on screen when the page scrolls. */
async function stickyTop(page: Page, viewport: { width: number; height: number }): Promise<void> {
  await page.setViewportSize({ width: viewport.width, height: 300 });
  await page.evaluate(() => window.scrollTo(0, document.documentElement.scrollHeight));
  const pos = await page.evaluate(() => ({
    scrolled: window.scrollY,
    top: document.querySelector(".top")!.getBoundingClientRect().top,
    headBottom: document.querySelector(".top")!.getBoundingClientRect().bottom,
    tabs: document.querySelector(".tabs")!.getBoundingClientRect().top,
  }));
  assert.ok(pos.scrolled > 0, `the page scrolls at height 300 (${JSON.stringify(pos)})`);
  assert.equal(pos.top, 0, "header stays at the top");
  assert.equal(pos.tabs, pos.headBottom, "tabs stay right under the header");
  await page.evaluate(() => window.scrollTo(0, 0));
  await page.setViewportSize(viewport);
}

for (const [size, viewport] of [
  ["1440x900", { width: 1440, height: 900 }],
  ["390x844", { width: 390, height: 844 }],
] as const) {
  test(`board states at ${size}`, async () => {
    const { h, s } = await start(viewport);
    try {
      await s.context.clock.install();
      await open(s.page);
      await check(s, "01-sign-in", size);

      // The enrolment's fingerprint, then the key prompt (a key that never answers: the browser's
      // dialog is the board's placeholder; the page shows "Waiting for your security key…").
      const silent = await s.addAuthenticator(h.state.credentials, { presence: false });
      await submit(s.page, h.state.username, h.mp);
      await s.page.getByRole("button", { name: "Touch your security key" }).waitFor({ timeout: 60_000 });
      await check(s, "02-sign-in-fingerprint", size);
      await s.page.getByRole("button", { name: "Touch your security key" }).click();
      await s.page.locator(".msg-progress", { hasText: "Waiting for your security key" }).waitFor();
      await check(s, "03-sign-in-security-key", size);
      // A removed key doesn't end the browser's prompt: reload, then a key without the account's
      // credentials, whose prompt ends at once (NotAllowedError → "Try again").
      await s.removeAuthenticator(silent);
      await s.page.reload();
      await s.page.locator("form.form").waitFor();
      const empty = await s.addAuthenticator([]);
      await submit(s.page, h.state.username, h.mp);
      await s.page.getByRole("button", { name: "Touch your security key" }).click({ timeout: 60_000 });
      await s.page.getByRole("button", { name: "Try again" }).waitFor({ timeout: 90_000 });
      await check(s, "04-sign-in-key-cancelled", size);
      await s.removeAuthenticator(empty);
      await s.addAuthenticator(h.state.credentials);
      await s.page.getByRole("button", { name: "Try again" }).click();
      await signedIn(s.page);

      await check(s, "05-list", size);
      await stickyTop(s.page, viewport);
      await s.page.fill(".search-input", "ex");
      await s.page.locator(".list-head", { hasText: "for “ex”" }).waitFor();
      await check(s, "06-list-search", size);
      await openItem(s.page, "Example");
      await check(s, "07-item-view", size);
      if (size === "390x844") await s.page.getByRole("button", { name: "← Results" }).click();
      await s.page.fill(".search-input", "");
      await openItem(s.page, "Visa");
      await check(s, "08-item-card", size);
      if (size === "390x844") {
        await s.page.getByRole("button", { name: "← Results" }).click();
      }
      await s.page.fill(".search-input", "");
      await openItem(s.page, "Bank");
      await s.page.locator('.field[data-field="password"] .btn-copy').click();
      await s.page.locator('.field[data-field="password"] .reauth').waitFor();
      await check(s, "09-item-sensitive-reauth", size);
      if (size === "390x844") await s.page.getByRole("button", { name: "← Results" }).click();
      await s.page.getByRole("button", { name: "Forget this browser" }).click();
      await s.page.locator(".confirm").waitFor();
      await check(s, "10-forget-confirm", size);
      await s.page.locator(".confirm").getByRole("button", { name: "Cancel" }).click();

      await s.context.clock.fastForward("15:01");
      await s.page.locator(".msg-attention", { hasText: "Signed out after 15 minutes without activity." }).waitFor({ timeout: 30_000 });
      await check(s, "11-session-expired", size);
    } finally {
      await stop(h, s);
    }
  });
}

// The Kreatura look (docs/KREATURA-THEME-HANDOFF.md "The Kreatura look"): IBM Plex Mono for all text,
// Amatic SC titles (round(1.55 x size)), square corners, the 3 px dashed focus ring and the cut-paper
// primary fill, at both board sizes, with every label still fitting; graphite and signal keep exactly
// the look they had (Space Grotesk, 4 px corners, 2 px solid ring, no ::before), and never fetch the
// Kreatura fonts.
const CUT = "polygon(0.8% 6%, 99% 0%, 100% 94%, 0% 100%)";
type Theme = "graphite" | "signal" | "kreatura";

async function seedTheme(page: Page, t: Theme): Promise<void> {
  await page.evaluate(
    (x) =>
      new Promise<void>((res, rej) => {
        const r = indexedDB.open("pvault-viewer");
        r.onsuccess = () => {
          const tx = r.result.transaction("device", "readwrite");
          tx.objectStore("device").put(x, "theme");
          tx.oncomplete = () => {
            r.result.close();
            res();
          };
        };
        r.onerror = () => rej(r.error);
      }),
    t,
  );
}

async function look(page: Page): Promise<Record<string, unknown>> {
  return page.evaluate(async () => {
    await document.fonts.ready;
    const cs = (e: Element, p?: string) => getComputedStyle(e, p);
    const h = document.querySelector("h1")!;
    const input = document.querySelector<HTMLInputElement>(".input")!;
    const pri = document.querySelector(".btn-primary");
    input.focus();
    const ring = cs(input);
    const fetched: string[] = [];
    document.fonts.forEach((f) => {
      if (f.status !== "unloaded") fetched.push(`${f.family.replace(/"/g, "")} ${f.weight}`);
    });
    return {
      ui: cs(document.body).fontFamily.split(",")[0],
      mono: cs(document.querySelector(".eyebrow")!).fontFamily.split(",")[0],
      title: [cs(h).fontFamily.split(",")[0], cs(h).fontWeight, cs(h).fontSize, cs(h).lineHeight, cs(h).letterSpacing],
      radius: cs(input).borderTopLeftRadius,
      ring: [ring.outlineStyle, ring.outlineWidth, ring.outlineOffset],
      pri: pri === null ? null : { own: cs(pri).backgroundColor, before: cs(pri, "::before").backgroundColor, clip: cs(pri, "::before").clipPath, content: cs(pri, "::before").content, elClip: cs(pri).clipPath },
      kreaturaFonts: fetched.filter((f) => /Plex|Amatic/.test(f)).sort(),
    };
  });
}

/** Nothing wider than the page, and no label wider than its own box unless it truncates by design. */
async function fitsPage(page: Page, what: string): Promise<void> {
  if (SHOTS) {
    mkdirSync(join(SHOTS, "themes"), { recursive: true });
    await page.screenshot({ path: join(SHOTS, "themes", `${what.replace(/[^a-z0-9]+/gi, "-")}.png`), fullPage: true });
  }
  const bad = await page.evaluate(() => {
    const out: string[] = [];
    const w = document.documentElement.clientWidth;
    if (document.documentElement.scrollWidth > w) out.push(`page scrolls sideways ${document.documentElement.scrollWidth} > ${w}`);
    for (const e of Array.from(document.querySelectorAll<HTMLElement>("button, .btn, .input, h1, .label, .lead, .row, .row-title, .tile, .field-label, .tab, .status, .wordmark"))) {
      if (e.getClientRects().length === 0) continue;
      const s = getComputedStyle(e);
      const r = e.getBoundingClientRect();
      if (r.right > w + 0.5) out.push(`${e.className} "${(e.textContent ?? "").slice(0, 30)}" past the edge`);
      if (s.textOverflow !== "ellipsis" && s.overflowX === "visible" && e.scrollWidth > e.clientWidth + 1) out.push(`${e.className} "${(e.textContent ?? "").slice(0, 30)}" ${e.scrollWidth} > ${e.clientWidth}`);
    }
    return out;
  });
  assert.deepEqual(bad, [], `${what}: everything fits`);
}

test("Kreatura look (fonts, titles, radius, focus ring, cut paper) at both sizes; graphite and signal unchanged", async () => {
  const { h, s } = await start({ width: 390, height: 844 });
  try {
    const page = s.page;
    await open(page);
    for (const t of ["graphite", "signal", "kreatura"] as const) {
      await seedTheme(page, t);
      await page.reload();
      await page.locator("form.form").waitFor();
      await page.waitForFunction((x) => document.documentElement.getAttribute("data-theme") === x, t);
      const { kreaturaFonts, ...l } = await look(page);
      const fetched = kreaturaFonts as string[];
      if (t === "kreatura") {
        assert.deepEqual(l, {
          ui: '"IBM Plex Mono"',
          mono: '"IBM Plex Mono"',
          title: ['"Amatic SC"', "700", "40px", "38px", "0.8px"],
          radius: "0px",
          ring: ["dashed", "3px", "3px"],
          pri: l["pri"] === null ? null : { own: "rgba(0, 0, 0, 0)", before: "rgb(226, 207, 160)", clip: CUT, content: '""', elClip: "none" },
        });
        for (const f of ["IBM Plex Mono 400", "Amatic SC 700"]) assert.ok(fetched.includes(f), `${f} fetched (${fetched.join(", ")})`);
      } else {
        // Exactly the look before the Kreatura look.
        assert.deepEqual(l, {
          ui: '"Space Grotesk"',
          mono: '"Fira Code"',
          title: ['"Space Grotesk"', "700", "26px", "31.2px", "normal"],
          radius: "4px",
          ring: ["solid", "2px", "2px"],
          pri: l["pri"] === null ? null : { own: t === "signal" ? "rgb(255, 106, 0)" : "rgb(157, 139, 255)", before: "rgba(0, 0, 0, 0)", clip: "none", content: "none", elClip: "none" },
        });
        assert.deepEqual(fetched, [], `${t} fetches no Kreatura font`);
      }
      for (const size of [{ width: 390, height: 844 }, { width: 1440, height: 900 }]) {
        await page.setViewportSize(size);
        await fitsPage(page, `${t} sign-in @${size.width}`);
      }
      await page.setViewportSize({ width: 390, height: 844 });
      assert.deepEqual(s.problems, [], `${t}: no CSP / Trusted Types problem`);
    }

    // Kreatura, signed in: the primary button's ring stays whole around its cut fill, the item title is
    // Amatic SC 37 px (24 x 1.55), avatar tiles are square, and the list and the item fit at both sizes.
    await s.addAuthenticator(h.state.credentials);
    await submit(page, h.state.username, h.mp);
    const touch = page.getByRole("button", { name: "Touch your security key" });
    await touch.waitFor({ timeout: 60_000 });
    const pri = await touch.evaluate((e) => ({ clip: getComputedStyle(e, "::before").clipPath, own: getComputedStyle(e).backgroundColor }));
    assert.deepEqual(pri, { clip: CUT, own: "rgba(0, 0, 0, 0)" });
    await touch.focus();
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Tab");
    const ring = await page.evaluate(() => {
      const a = document.activeElement as HTMLElement;
      const st = getComputedStyle(a);
      return { text: a.textContent, clip: st.clipPath, ring: [st.outlineStyle, st.outlineWidth, st.outlineOffset, st.outlineColor] };
    });
    assert.deepEqual(ring, { text: "Touch your security key", clip: "none", ring: ["dashed", "3px", "3px", "rgb(226, 207, 160)"] });
    await touch.click();
    await signedIn(page);
    // The harness account is graphite, so the session switched the page back: show Kreatura by hand (the
    // attribute is all the page sets for a theme; set again before each measure in case a sync re-applies).
    const kreatura = () => page.evaluate(() => document.documentElement.setAttribute("data-theme", "kreatura"));
    for (const size of [{ width: 390, height: 844 }, { width: 1440, height: 900 }]) {
      await page.setViewportSize(size);
      await kreatura();
      await page.evaluate(() => document.fonts.ready);
      await fitsPage(page, `kreatura list @${size.width}`);
      await openItem(page, "Example");
      await kreatura();
      await page.evaluate(() => document.fonts.ready);
      const it = await page.evaluate(() => {
        const t = getComputedStyle(document.querySelector(".item-title")!);
        return { title: [t.fontFamily.split(",")[0], t.fontSize, t.lineHeight], tile: getComputedStyle(document.querySelector(".tile")!).borderTopLeftRadius };
      });
      assert.deepEqual(it, { title: ['"Amatic SC"', "37px", "35.15px"], tile: "0px" });
      await fitsPage(page, `kreatura item @${size.width}`);
      if (size.width === 390) await page.getByRole("button", { name: "← Results" }).click();
      await page.fill(".search-input", "");
    }
    // Screenshots only (PVAULT_E2E_SHOTS): the signed-in list in every theme at desktop size, shown the
    // way a session's theme is (the attribute and the note's text, as followSessionTheme does). No assertion.
    if (SHOTS) {
      await page.setViewportSize({ width: 1440, height: 900 });
      for (const [t, label] of [["graphite", "Graphite"], ["signal", "Signal"], ["kreatura", "Kreatura"]] as const) {
        await page.evaluate(([x, l]) => {
          document.documentElement.setAttribute("data-theme", x);
          const note = document.querySelector('[data-testid="theme-note"]');
          if (note !== null) note.textContent = `Theme: ${l}. Change it in the desktop or phone app.`;
        }, [t, label] as const);
        await page.evaluate(() => document.fonts.ready);
        await page.waitForTimeout(150);
        mkdirSync(join(SHOTS, "themes"), { recursive: true });
        await page.screenshot({ path: join(SHOTS, "themes", `list-${t}-1440.png`) });
      }
    }
    assert.deepEqual(s.problems, [], "no CSP / Trusted Types problem");
  } finally {
    await stop(h, s);
  }
});
