// The account's UI theme (data-model §2.9) against the real server (ext-harness), standalone:
// - before set-up every page follows the cached value (graphite by default; a cached "signal" re-themes
//   open pages at once; anything that isn't a theme id is graphite);
// - after the enrolment the account's theme wins over the cache; Settings → Theme saves it on the
//   account (it survives a lock and a stale cache), and a failed save (server unreachable) goes back
//   and says "Couldn't save the theme";
// - the prompts and approval UI render with both token sets: the locked popup's unlock form, the
//   save/update bar and the inline suggestions (their frames are drawn by the content script with the
//   theme the worker passes), with the text on them readable (≥ 4.5:1 measured on the computed styles).
// Synthetic data only.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { DEFAULT_HOSTS, type Vault, defaultSeed, startVault } from "./flows.js";
import { shot } from "./shots.js";
import { html } from "./sites.js";

const ROOT = fileURLToPath(new URL("../../../../", import.meta.url));
const THEMES = (JSON.parse(readFileSync(`${ROOT}design/themes.json`, "utf8")) as { themes: Record<"graphite" | "signal" | "kreatura", Record<string, string>> }).themes;
type Theme = "graphite" | "signal" | "kreatura";

const rgb = (hex: string): string => `rgb(${parseInt(hex.slice(1, 3), 16)}, ${parseInt(hex.slice(3, 5), 16)}, ${parseInt(hex.slice(5, 7), 16)})`;

function lum(c: string): number {
  const m = c.match(/\d+/g)!.slice(0, 3).map((x) => Number(x) / 255).map((x) => (x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4));
  return 0.2126 * m[0]! + 0.7152 * m[1]! + 0.0722 * m[2]!;
}
const contrast = (a: string, b: string): number => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05);

const DONE = html("<!doctype html><title>Welcome</title><p>Signed in.</p>");
const HOSTS = [...DEFAULT_HOSTS, "new.example.test", "auth.example.org"];

async function themeOf(p: Page | Frame): Promise<{ attr: string | null; bg: string; fg: string }> {
  return p.evaluate(() => ({
    attr: document.documentElement.getAttribute("data-theme"),
    bg: getComputedStyle(document.body).backgroundColor,
    fg: getComputedStyle(document.body).color,
  }));
}

async function waitTheme(p: Page | Frame, t: Theme): Promise<void> {
  await p.waitForFunction((x) => document.documentElement.getAttribute("data-theme") === x, t, { timeout: 15_000 });
}

/** Computed colour and background of the first element matching `sel` (background from the nearest painted ancestor). */
async function colours(p: Page | Frame, sel: string): Promise<{ fg: string; bg: string }> {
  return p.locator(sel).first().evaluate((e) => {
    let b: Element | null = e;
    let bg = "rgba(0, 0, 0, 0)";
    while (b && (bg === "rgba(0, 0, 0, 0)" || bg === "transparent")) {
      bg = getComputedStyle(b).backgroundColor;
      b = b.parentElement;
    }
    return { fg: getComputedStyle(e).color, bg };
  });
}

/** The cream fill of a primary button: its own background, or in Kreatura its clipped ::before layer. */
async function fill(p: Page | Frame, sel: string): Promise<{ fg: string; bg: string; own: string; before: string; clip: string; content: string }> {
  return p.locator(sel).first().evaluate((e) => {
    const b = getComputedStyle(e, "::before");
    const own = getComputedStyle(e).backgroundColor;
    const transparent = own === "rgba(0, 0, 0, 0)";
    return { fg: getComputedStyle(e).color, bg: transparent ? b.backgroundColor : own, own, before: b.backgroundColor, clip: b.clipPath, content: b.content };
  });
}

const CUT = "polygon(0.8% 6%, 99% 0%, 100% 94%, 0% 100%)";

/** The look rules (docs/KREATURA-THEME-HANDOFF.md "The Kreatura look") on a primary button: Kreatura's
 *  fill is a clipped ::before over a transparent button; graphite and signal have no ::before at all. */
function assertPrimary(t: Theme, f: Awaited<ReturnType<typeof fill>>, what: string): void {
  if (t === "kreatura") {
    assert.equal(f.own, "rgba(0, 0, 0, 0)", `${what}: the button itself is transparent`);
    assert.equal(f.clip, CUT, `${what}: cut paper`);
    assert.equal(f.content, '""', what);
  } else {
    assert.equal(f.content, "none", `${what}: no ::before in ${t}`);
    assert.equal(f.clip, "none", what);
  }
}

/** Every visible button / row / header part of the 380 px popup fits: nothing sticks out of the popup, and a
 *  label that doesn't truncate by design (text-overflow: ellipsis) isn't wider than its box. */
async function fits(p: Page, what: string): Promise<void> {
  await shot(p, `theme-${what.replaceAll(" ", "-")}`);
  const [bad, n] = await p.evaluate(() => {
    const out: string[] = [];
    let n = 0;
    const root = document.body.getBoundingClientRect();
    const sel = "button, .c-btn, .p-row, .p-head, .p-tab, .c-chip, .p-foot, .p-theme, .p-status, .p-item-head, .p-seg, h1, label, .c-hint";
    for (const e of Array.from(document.querySelectorAll<HTMLElement>(sel))) {
      const s = getComputedStyle(e);
      if (e.getClientRects().length === 0 || s.visibility === "hidden") continue;
      n++;
      const r = e.getBoundingClientRect();
      const name = `${e.tagName.toLowerCase()}.${e.className}[${e.dataset["testid"] ?? ""}] "${(e.textContent ?? "").trim().slice(0, 30)}"`;
      if (r.right > root.right + 0.5 || r.left < root.left - 0.5) out.push(`${name} outside the popup (${r.left}..${r.right})`);
      if (s.textOverflow !== "ellipsis" && e.scrollWidth > e.clientWidth + 1) out.push(`${name} scrollWidth ${e.scrollWidth} > ${e.clientWidth}`);
    }
    for (const e of [document.documentElement, document.body, ...Array.from(document.querySelectorAll<HTMLElement>(".p-body, .p-item-body"))]) {
      if (e.scrollWidth > e.clientWidth + 1) out.push(`${e.tagName.toLowerCase()}.${e.className} scrolls sideways (${e.scrollWidth} > ${e.clientWidth})`);
    }
    return [out, n] as const;
  });
  assert.deepEqual(bad, [], `${what}: labels fit the 380 px popup`);
  assert.ok(n >= 3, `${what}: ${n} elements measured`);
}

/** Fonts the page has fetched (status loaded or loading). */
async function fetchedFonts(p: Page | Frame): Promise<string[]> {
  return p.evaluate(async () => {
    await document.fonts.ready;
    const out: string[] = [];
    document.fonts.forEach((f) => {
      if (f.status !== "unloaded") out.push(`${f.family.replace(/"/g, "")} ${f.weight}`);
    });
    return out;
  });
}

async function cache(v: Vault): Promise<unknown> {
  return v.sw.evaluate(async () => (await (globalThis as unknown as { chrome: { storage: { local: { get(k: string): Promise<Record<string, unknown>> } } } }).chrome.storage.local.get("pv_theme"))["pv_theme"]);
}

async function setCache(v: Vault, value: unknown): Promise<void> {
  await v.sw.evaluate(async (x) => {
    await (globalThis as unknown as { chrome: { storage: { local: { set(o: object): Promise<void> } } } }).chrome.storage.local.set({ pv_theme: x });
  }, value);
}

async function waitCache(v: Vault, want: string): Promise<void> {
  const deadline = Date.now() + 15_000;
  while ((await cache(v)) !== want) {
    if (Date.now() > deadline) throw new Error(`pv_theme ${String(await cache(v))}, expected ${want}`);
    await new Promise((r) => setTimeout(r, 100));
  }
}

/** Settings → Theme in the popup; resolves once the account has it (the worker's cache). */
async function chooseTheme(v: Vault, t: Theme): Promise<void> {
  const popup = await v.openPopup();
  try {
    const b = popup.getByTestId(`theme-${t}`);
    await b.waitFor({ state: "visible", timeout: 15_000 });
    if ((await b.getAttribute("aria-pressed")) !== "true") await b.click();
    await waitCache(v, t);
    await waitTheme(popup, t);
  } finally {
    await popup.close();
  }
}

async function barFrame(page: Page): Promise<Frame> {
  for (let i = 0; i < 150; i++) {
    const f = page.frames().find((x) => x.url().includes("/notify.html"));
    if (f) {
      await f.getByTestId("message").waitFor({ state: "visible", timeout: 15_000 });
      return f;
    }
    await page.waitForTimeout(100);
  }
  throw new Error("no save bar");
}

async function inlineFrame(page: Page): Promise<Frame> {
  await page.click("input[name=email]");
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  await page.waitForTimeout(600);
  const box = (await page.locator("input[name=email]").boundingBox())!;
  await page.mouse.click(box.x + box.width - 6 - 13, box.y + box.height / 2);
  await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

describe("account theme (data-model §2.9)", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: HOSTS,
      routes: { "/done": DONE },
      seed: (sites) => [
        ...defaultSeed(sites),
        { title: "Theme check", username: "theme-user", password: "synthetic-Theme-4k8", urls: [{ mode: "host", value: "https://auth.example.org/" }] },
      ],
    });
  });

  after(async () => {
    await v?.close();
  });

  it("before set-up: pages follow the cached value; junk is graphite", async () => {
    const popup = await v.openPopup();
    const setup = await v.openSetup();
    await waitTheme(popup, "graphite");
    assert.equal((await themeOf(popup)).bg, rgb(THEMES.graphite["bg"]!));
    await setCache(v, "signal");
    for (const p of [popup, setup]) {
      await waitTheme(p, "signal");
      const t = await themeOf(p);
      assert.equal(t.bg, rgb(THEMES.signal["bg"]!));
      assert.equal(t.fg, rgb(THEMES.signal["text"]!));
    }
    await setCache(v, "kreatura");
    for (const p of [popup, setup]) {
      await waitTheme(p, "kreatura");
      const t = await themeOf(p);
      assert.equal(t.bg, rgb(THEMES.kreatura["bg"]!));
      assert.equal(t.fg, rgb(THEMES.kreatura["text"]!));
    }
    // The setup tab's title (30 px bold) is Amatic SC 46 px in Kreatura, back to Space Grotesk 30 px in signal.
    const title = () => setup.evaluate(() => { const s = getComputedStyle(document.querySelector("h1.su-title")!); return [s.fontFamily.split(",")[0], s.fontSize, s.lineHeight]; });
    assert.deepEqual(await title(), ['"Amatic SC"', "46px", "43.7px"]);
    for (const junk of ["SIGNAL", "Kreatura", "dark", 7, { theme: "signal" }]) {
      await setCache(v, junk);
      await waitTheme(popup, "graphite");
    }
    await setCache(v, "signal");
    await waitTheme(setup, "signal");
    assert.deepEqual(await title(), ['"Space Grotesk"', "30px", "36px"]);
    await popup.close();
    await setup.close();
  });

  it("after the enrolment the account's theme wins; Settings → Theme saves it on the account", async () => {
    await v.enrol();
    // The account has no theme yet: graphite, over the cached "signal".
    await waitCache(v, "graphite");
    const popup = await v.openPopup();
    await popup.getByTestId("theme-row").waitFor({ state: "visible", timeout: 15_000 });
    await waitTheme(popup, "graphite");
    assert.equal(await popup.getByTestId("theme-graphite").getAttribute("aria-pressed"), "true");
    assert.equal(await popup.getByRole("group", { name: "Theme" }).count(), 1);
    assert.deepEqual(await popup.getByRole("group", { name: "Theme" }).getByRole("button").allTextContents(), ["Graphite", "Signal", "Kreatura"]);
    const setup = await v.openSetup();
    await popup.getByTestId("theme-signal").click();
    await waitTheme(popup, "signal");
    await waitCache(v, "signal");
    await waitTheme(setup, "signal");
    assert.equal(await popup.getByTestId("theme-signal").getAttribute("aria-pressed"), "true");
    assert.ok(await popup.getByTestId("theme-error").isHidden());
    // The row follows the cache when the worker updates it after the popup opened (review 2), and the
    // page keeps a synchronous copy for its first paint (review 7).
    await setCache(v, "graphite");
    await popup.waitForFunction(() => document.querySelector('[data-testid="theme-graphite"]')?.getAttribute("aria-pressed") === "true", undefined, { timeout: 10_000 });
    assert.equal(await popup.evaluate(() => localStorage.getItem("pv_theme")), "graphite");
    await setCache(v, "signal");
    await popup.waitForFunction(() => document.querySelector('[data-testid="theme-signal"]')?.getAttribute("aria-pressed") === "true", undefined, { timeout: 10_000 });
    await popup.close();
    // First paint: a new page is in the theme before its own script ran.
    const early = await v.context.newPage();
    await early.addInitScript(() => {
      document.addEventListener("readystatechange", () => {
        if (document.readyState === "interactive") (window as unknown as { __early: string | null }).__early = document.documentElement.getAttribute("data-theme");
      });
    });
    await early.goto(`chrome-extension://${v.extId}/pages/setup.html`);
    assert.equal(await early.evaluate(() => (window as unknown as { __early: string | null }).__early), "signal");
    await early.close();
    await setup.close();
    // On the account, not just here: a stale cache is corrected by the next unlock.
    await v.lock();
    await setCache(v, "graphite");
    await v.unlock();
    await waitCache(v, "signal");
  });

  it("a save that fails (server unreachable) goes back and says so", async () => {
    const popup = await v.openPopup();
    await popup.getByTestId("theme-row").waitFor({ state: "visible", timeout: 15_000 });
    await waitTheme(popup, "signal");
    v.setApiDown(true);
    try {
      await popup.getByTestId("theme-graphite").click();
      await popup.getByTestId("theme-error").waitFor({ state: "visible", timeout: 60_000 });
      assert.equal(await popup.getByTestId("theme-error").textContent(), "Couldn't save the theme");
      await waitTheme(popup, "signal");
      assert.equal(await popup.getByTestId("theme-signal").getAttribute("aria-pressed"), "true");
      assert.equal(await cache(v), "signal");
    } finally {
      v.setApiDown(false);
      await popup.close();
    }
  });

  for (const t of ["signal", "kreatura", "graphite"] as const) {
    it(`${t}: the unlock prompt, the save bar and the inline suggestions render with its tokens, text readable`, async () => {
      await v.waitForState("unlocked", 30_000).catch(async () => v.unlock());
      await chooseTheme(v, t);
      const tok = THEMES[t];

      // The popup's screens at 380 px (Plex Mono is wider than Space Grotesk): home, item view, generator.
      {
        const site = await v.openSite("https", "auth.example.org");
        const popup = await v.openPopup(site);
        await waitTheme(popup, t);
        await popup.getByTestId("frame-top").waitFor({ timeout: 15_000 });
        await popup.evaluate(() => document.fonts.ready);
        await fits(popup, `${t} home`);
        if (t === "kreatura") {
          const h = await popup.evaluate(() => getComputedStyle(document.querySelector("[data-testid=frame-top] h2, [data-testid=frame-top] .c-label, [data-testid=frame-top] .p-sec") ?? document.body).fontFamily);
          assert.match(h, /^"IBM Plex Mono"/, "section labels are Plex Mono (bold under 20 px stays Plex Mono)");
        }
        await popup.getByTestId("frame-top").getByTestId("match").getByTestId("row-open").first().click({ timeout: 15_000 });
        const item = popup.getByTestId("item-view");
        await item.waitFor({ timeout: 10_000 });
        await fits(popup, `${t} item view`);
        await popup.mouse.move(370, 590); // off the Fill button (the row's click left the pointer over it)
        const f = await fill(popup, '[data-testid="item-view"] [data-testid="fill"]');
        assert.equal(f.bg, rgb(tok["accent"]!));
        assert.ok(contrast(f.fg, f.bg) >= 4.5);
        assertPrimary(t, f, "Fill this page");
        await item.getByRole("button", { name: "Back" }).click();
        await popup.getByTestId("frame-top").waitFor({ timeout: 10_000 });
        await popup.keyboard.press("Alt+KeyG");
        await popup.getByTestId("generator").waitFor({ timeout: 5_000 });
        await fits(popup, `${t} generator`);
        await popup.close();
        await site.close();
      }

      // Inline suggestions (in-page dropdown): our frame in the page + the iframe's own surface.
      const page = await v.openSite("https", "auth.example.org");
      const offer = JSON.parse((await page.evaluate(() => document.documentElement.dataset["pvaultOffer"]))!) as { inline: number };
      assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultTheme"]), t, "the worker passes the theme with content.fillState");
      const inl = await inlineFrame(page);
      await waitTheme(inl, t);
      const frameBox = await (await inl.frameElement()).evaluate((e) => ({ border: getComputedStyle(e as Element).borderTopColor, bg: getComputedStyle(e as Element).backgroundColor, radius: getComputedStyle(e as Element).borderTopLeftRadius }));
      assert.deepEqual(frameBox, { border: rgb(tok["border_strong"]!), bg: rgb(tok["raised"]!), radius: t === "kreatura" ? "0px" : "6px" });
      assert.equal((await themeOf(inl)).bg, rgb(tok["raised"]!));
      const row = inl.getByTestId("inline-match").first();
      await row.waitFor({ state: "visible", timeout: 10_000 }).catch(async () => {
        throw new Error(`no inline row; offer ${JSON.stringify(offer)}; frame: ${await inl.locator("body").textContent()}`);
      });
      await page.waitForTimeout(800); // the iframe's own visibility gate
      await row.hover();
      await inl.waitForFunction((bg) => getComputedStyle(document.querySelector('[data-testid="inline-match"]')!).backgroundColor === bg, rgb(tok["selection"]!), { timeout: 5_000 });
      const sel = await colours(inl, '[data-testid="inline-match"] .c-row-t');
      assert.equal(sel.bg, rgb(tok["selection"]!));
      assert.ok(contrast(sel.fg, sel.bg) >= 4.5, `inline selected row ${sel.fg} on ${sel.bg}`);
      await shot(page, `theme-${t}-inline`);
      await page.keyboard.press("Escape");

      // Save/update bar: a new login on a new site.
      await page.goto(v.sites.url("https", "new.example.test", "/login"));
      await page.waitForFunction(() => document.documentElement.dataset["pvaultLoginForms"] !== undefined, undefined, { timeout: 10_000 });
      await page.locator('input[type="email"]').fill(`theme-${t}@example.test`);
      await page.locator('input[type="password"]').fill(`synthetic-Theme-${t}-9q`);
      await Promise.all([page.waitForURL(/\/done$/, { timeout: 30_000 }), page.getByRole("button", { name: "Sign in" }).click()]);
      const bar = await barFrame(page);
      await waitTheme(bar, t);
      const barBox = await (await bar.frameElement()).evaluate((e) => ({ border: getComputedStyle(e as Element).borderTopColor, bg: getComputedStyle(e as Element).backgroundColor, radius: getComputedStyle(e as Element).borderTopLeftRadius }));
      assert.deepEqual(barBox, { border: rgb(tok["border_strong"]!), bg: rgb(tok["raised"]!), radius: t === "kreatura" ? "0px" : "6px" });
      const msg = await colours(bar, '[data-testid="message"]');
      assert.ok(contrast(msg.fg, msg.bg) >= 4.5, `save bar text ${msg.fg} on ${msg.bg}`);
      const pri = await fill(bar, ".c-btn.pri");
      assert.equal(pri.bg, rgb(tok["accent"]!));
      assert.equal(pri.fg, rgb(tok["on_accent"]!));
      assertPrimary(t, pri, "save bar primary");
      await page.close();

      // The unlock prompt (locked popup): the MP field, the primary button, the text.
      await v.lock();
      const popup = await v.openPopup();
      await popup.locator('form[data-state="locked"]').waitFor({ state: "visible", timeout: 15_000 });
      await waitTheme(popup, t);
      assert.equal((await themeOf(popup)).bg, rgb(tok["bg"]!));
      const unlock = await fill(popup, '[data-testid="unlock"]');
      assert.equal(unlock.bg, rgb(tok["accent"]!));
      assert.equal(unlock.fg, rgb(tok["on_accent"]!));
      assert.ok(contrast(unlock.fg, unlock.bg) >= 4.5);
      assertPrimary(t, unlock, "unlock");
      // The look (Kreatura) or exactly the look before it (graphite, signal): fonts, title, radius, ring.
      const look = await popup.evaluate(() => {
        const cs = (s: string) => getComputedStyle(document.querySelector(s)!);
        const h = cs("h1.p-h");
        const mp = document.querySelector<HTMLInputElement>('[data-testid="mp"]')!;
        mp.focus();
        const ring = getComputedStyle(mp);
        return {
          ui: getComputedStyle(document.body).fontFamily,
          mono: cs(".c-kbd").fontFamily,
          title: [h.fontFamily, h.fontWeight, h.fontSize, h.lineHeight, h.letterSpacing],
          radius: [ring.borderTopLeftRadius, cs('[data-testid="unlock"]').borderTopLeftRadius, cs(".c-kbd").borderTopLeftRadius],
          ring: [ring.outlineStyle, ring.outlineWidth, ring.outlineOffset, ring.outlineColor],
          kbdClip: cs('[data-testid="unlock"] .c-kbd').clipPath,
        };
      });
      if (t === "kreatura") {
        assert.match(look.ui, /^"IBM Plex Mono", /);
        assert.match(look.mono, /^"IBM Plex Mono", /);
        assert.deepEqual(look.title, ['"Amatic SC", "IBM Plex Mono", ui-monospace, monospace', "700", "31px", "29.45px", "0.62px"]);
        assert.deepEqual(look.radius, ["0px", "0px", "0px"]);
        assert.deepEqual(look.ring, ["dashed", "3px", "3px", rgb(tok["accent"]!)]);
        assert.equal(look.kbdClip, "none", "key chips on the primary are translucent, not cream: not cut");
      } else {
        // Unchanged from before the Kreatura look.
        assert.match(look.ui, /^"Space Grotesk", /);
        assert.match(look.mono, /^"Fira Code", /);
        assert.deepEqual(look.title, ['"Space Grotesk", system-ui, sans-serif', "700", "20px", "26px", "normal"]);
        assert.deepEqual(look.radius, ["4px", "4px", "3px"]);
        assert.deepEqual(look.ring, ["solid", "2px", "2px", rgb(tok["accent"]!)]);
        assert.equal(look.kbdClip, "none");
      }
      // Keyboard focus on the primary button: the ring is drawn whole around it (the fill is clipped, the button isn't).
      await popup.keyboard.press("Tab");
      const btnRing = await popup.evaluate(() => {
        const a = document.activeElement as HTMLElement;
        const s = getComputedStyle(a);
        return { id: a.dataset["testid"], clip: s.clipPath, ring: [s.outlineStyle, s.outlineWidth, s.outlineOffset] };
      });
      assert.equal(btnRing.id, "unlock");
      assert.equal(btnRing.clip, "none");
      assert.deepEqual(btnRing.ring, t === "kreatura" ? ["dashed", "3px", "3px"] : ["solid", "2px", "2px"]);
      const fonts = await fetchedFonts(popup);
      if (t === "kreatura") {
        for (const f of ["IBM Plex Mono 400", "IBM Plex Mono 700", "Amatic SC 700"]) assert.ok(fonts.includes(f), `${f} fetched (${fonts.join(", ")})`);
      } else {
        assert.ok(!fonts.some((f) => /Plex|Amatic/.test(f)), `${t} fetches no Kreatura font (${fonts.join(", ")})`);
      }
      await fits(popup, `${t} locked`);
      for (const s of ["h1", ".p-text", 'label[for="mp"]', '[data-testid="mp"]']) {
        const c = await colours(popup, s);
        assert.ok(contrast(c.fg, c.bg) >= 4.5, `${s}: ${c.fg} on ${c.bg}`);
      }
      await popup.close();
      await v.unlock();
    });
  }
});
