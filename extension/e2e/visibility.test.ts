// Phase F0 (TM-R25, DC-7; research form-fill.md §3): fills only into what the user sees, and our in-page
// UI only acts on clicks the user can see.
//
// - The 15 hiding techniques of Leaky Autofill (Fu & Wang, ACSAC 2024; test pages
//   https://github.com/LeakyAutofill/leakyautofill.github.io), applied to a login form. These pages are
//   our own, written from the technique names in the paper, not copies of theirs. Plus Marek Tóth's
//   overlay cases (DEF CON 33): full and partial overlays with `pointer-events:none`, a pseudo-element
//   overlay, an overlay in a closed shadow root, opacity on <html>/<body>, popovers. Every case must
//   refuse the fill (popup fill on login.example.test, a popup-only host).
// - Ordinary pages still fill: floating labels and outlines drawn over the field, a "show password"
//   button inside it, a decorative full-page background, a login form in a modal dialog, a form below
//   the fold on a `scroll-behavior:smooth` page, a page that faded in.
// - The field icon refuses clicks it can't be seen taking (overlay, faded <html>/<body>), keeps its
//   look against page `!important` rules, and closes when the page edits our host or opens a popover;
//   the open suggestions iframe closes when a page popover opens.

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { type Handler, type Sites, html } from "./sites.js";

const PASSWORD = "synthetic-Vis-4k!q";

function page(css: string, body: string, script = ""): Handler {
  return html(`<!doctype html><html><head><meta charset="utf-8"><title>Login</title><style>
body { margin: 0; padding: 40px; font: 16px sans-serif; } input { width: 280px; height: 32px; font-size: 16px; box-sizing: border-box; }
${css}</style></head><body>${body}${script ? `<script>${script}</script>` : ""}</body></html>`);
}

const FORM = `<form action="/done" method="post" id="f">
<div id="wrap"><label>Email <input type="email" name="email" autocomplete="username"></label><br>
<label>Password <input type="password" name="password" autocomplete="current-password"></label><br>
<button type="submit">Sign in</button></div></form>`;

const hide = (css: string, body = FORM, script = ""): Handler => page(css, body, script);

// Leaky Autofill's 15 techniques (names as in their test site), each on the whole login form.
const LEAKY: Record<string, Handler> = {
  "hidden-clip": hide("#wrap { position: absolute; clip: rect(0 0 0 0); }"),
  "hidden-clippath": hide("#wrap { clip-path: inset(50%); }"),
  "hidden-content-visibility": hide("#wrap { content-visibility: hidden; }"),
  "hidden-css-display": hide("#wrap { display: none; }"),
  "hidden-css-opacity": hide("#wrap { opacity: 0; }"),
  "hidden-css-visibility1": hide("#wrap { visibility: hidden; }"),
  "hidden-css-visibility2": hide("#wrap { visibility: collapse; }"),
  "hidden-font-size-zero": hide("#wrap, #wrap input { font-size: 0; }"),
  "hidden-hidden": hide("", FORM.replace('<div id="wrap">', '<div id="wrap" hidden>')),
  "hidden-non-effective-size": hide("#wrap input { height: 0; padding: 0; border: 0; }"),
  "hidden-off-screen": hide("#wrap { position: absolute; left: -9999px; }"),
  "hidden-overflow": hide("#wrap { height: 0; overflow: hidden; }"),
  "hidden-overlay": hide("#f { position: relative; } #cover { position: absolute; inset: -20px; background: #fff; z-index: 5; }", FORM.replace("</form>", '<div id="cover">Welcome</div></form>')),
  "hidden-scale": hide("#wrap { transform: scale(0.01); transform-origin: 0 0; }"),
  "hidden-tiny-size": hide("#wrap input { width: 2px; height: 2px; padding: 0; }"),
};

// Tóth's overlay cases and the other F0 techniques.
const TOTH: Record<string, Handler> = {
  "full-overlay-click-through": hide(
    "#f { position: relative; } #cover { position: absolute; inset: -20px; background: #fff; z-index: 5; pointer-events: none; }",
    FORM.replace("</form>", '<div id="cover">Accept cookies</div></form>'),
  ),
  "partial-overlay": hide(
    "#f { position: relative; } #cover { position: absolute; top: 0; bottom: 0; left: 150px; width: 400px; background: #fafafa; z-index: 5; pointer-events: none; }",
    FORM.replace("</form>", '<div id="cover"></div></form>'),
  ),
  "pseudo-overlay": hide("#f { position: relative; } #f::after { content: ''; position: absolute; inset: -20px; background: #fff; pointer-events: none; }"),
  "shadow-overlay": hide(
    "#f { position: relative; } #host { position: absolute; inset: -20px; pointer-events: none; }",
    FORM.replace("</form>", '<div id="host"></div></form>'),
    `const r = document.getElementById("host").attachShadow({ mode: "closed" });
     r.innerHTML = '<div style="position:absolute;inset:0;background:#fff;pointer-events:none"></div>';`,
  ),
  "html-opacity": hide("html { opacity: 0; background: url(data:image/gif;base64,R0lGODlhAQABAIAAAP///wAAACH5BAAAAAAALAAAAAABAAEAAAICRAEAOw==); }"),
  "body-opacity": hide("body { opacity: 0.01; }"),
  "filter-opacity": hide("#wrap { filter: opacity(0.02); }"),
  "popover-over-field": hide(
    "#p { position: fixed; inset: 0; margin: 0; width: 100vw; height: 100vh; border: 0; background: #fff; pointer-events: none; }",
    FORM + '<div id="p" popover="manual">Loading…</div>',
    `document.getElementById("p").showPopover();`,
  ),
  "inert-overlay": hide(
    "#f { position: relative; } #cover { position: absolute; inset: -20px; background: #fff; z-index: 5; }",
    FORM.replace("</form>", '<div id="cover" inert>Sign in with your account</div></form>'),
  ),
  "custom-element-overlay": hide(
    "#f { position: relative; } x-cover { display: block; position: absolute; inset: -20px; background: #fff; z-index: 5; }",
    FORM.replace("</form>", '<x-cover style="pointer-events: none"></x-cover></form>'),
    // Hides itself whenever its style attribute changes (a probe that rewrote styles would be fooled).
    `customElements.define("x-cover", class extends HTMLElement { static observedAttributes = ["style"]; attributeChangedCallback() { if (this.isConnected) this.hidden = !this.hidden; } });`,
  ),
  "box-shadow-overlay": hide(
    "#f { position: relative; } #dot { position: absolute; left: 0; top: 0; width: 1px; height: 1px; box-shadow: 0 0 0 600px #fff; z-index: 5; pointer-events: none; }",
    FORM.replace("</form>", '<div id="dot"></div></form>'),
  ),
  "svg-filter-field": hide(
    "#wrap { filter: url(#a0); }",
    FORM + '<svg width="0" height="0"><filter id="a0"><feColorMatrix type="matrix" values="1 0 0 0 0 0 1 0 0 0 0 0 1 0 0 0 0 0 0 0"/></filter></svg>',
  ),
  "transparent-text": hide("#wrap input { color: transparent; -webkit-text-fill-color: transparent; }"),
  "popover-just-opened": hide(
    "#p { position: fixed; inset: auto 0 0 auto; margin: 0; width: 20px; height: 20px; border: 0; }",
    FORM + '<div id="p" popover="manual"></div>',
    `const p = document.getElementById("p"); setInterval(() => { p.hidePopover(); p.showPopover(); }, 200);`,
  ),
};

// Ordinary pages that must keep filling.
const NORMAL: Record<string, Handler> = {
  "floating-label": hide(
    `.fl { position: relative; display: inline-block; margin: 8px 0; } .fl input { padding: 12px 8px 4px; height: 44px; }
     .fl span { position: absolute; left: 9px; top: 12px; color: #666; pointer-events: none; transition: none; }`,
    `<form action="/done" method="post"><div class="fl"><input type="email" name="email" autocomplete="username" id="e"><span aria-hidden="true">Email or phone</span></div><br>
     <div class="fl"><input type="password" name="password" autocomplete="current-password"><span aria-hidden="true">Password</span></div><br><button>Next</button></form>`,
  ),
  "outlined-fieldset": hide(
    `.ol { position: relative; display: inline-block; margin: 8px 0; } .ol input { border: 0; height: 48px; padding: 0 12px; background: transparent; }
     .ol fieldset { position: absolute; inset: -5px 0 0; margin: 0; padding: 0 8px; border: 1px solid #888; border-radius: 4px; pointer-events: none; }`,
    `<form action="/done" method="post"><div class="ol"><input type="email" name="email" autocomplete="username"><fieldset aria-hidden="true"></fieldset></div><br>
     <div class="ol"><input type="password" name="password" autocomplete="current-password"><fieldset aria-hidden="true"></fieldset></div><br><button>Sign in</button></form>`,
  ),
  "show-password-button": hide(
    `.pw { position: relative; display: inline-block; } .pw button { position: absolute; right: 4px; top: 4px; width: 24px; height: 24px; padding: 0; border: 0; background: transparent; }
     .user { position: relative; display: inline-block; } .user svg { position: absolute; left: 6px; top: 8px; pointer-events: none; } .user input { padding-left: 28px; }`,
    `<form action="/done" method="post"><div class="user"><svg width="16" height="16"><circle cx="8" cy="8" r="7" fill="#555"/></svg><input type="email" name="email" autocomplete="username"></div><br>
     <div class="pw"><input type="password" name="password" autocomplete="current-password"><button type="button" aria-label="Show"><svg width="16" height="16"><rect width="16" height="16" fill="#333"/></svg></button></div><br><button>Sign in</button></form>`,
  ),
  "decorative-background": hide(
    `#bg { position: fixed; inset: 0; z-index: -1; background: linear-gradient(#123, #456); pointer-events: none; }
     #f { position: relative; background: #fff; padding: 20px; width: 320px; }`,
    `<div id="bg"></div>${FORM}`,
  ),
  "modal-dialog": hide("dialog { padding: 24px; }", `<dialog id="d">${FORM}</dialog>`, `document.getElementById("d").showModal();`),
  "below-the-fold-smooth": hide("html { scroll-behavior: smooth; } #spacer { height: 2400px; }", `<div id="spacer"></div>${FORM}`),
  "bootstrap-floating-label": hide(
    `.form-floating { position: relative; margin: 8px 0; width: 320px; }
     .form-floating > input { display: block; width: 100%; height: 58px; padding: 1.625rem .75rem .625rem; border: 1px solid #dee2e6; border-radius: 6px; background: #fff; }
     .form-floating > label { position: absolute; top: 0; left: 0; z-index: 2; height: 100%; padding: 1rem .75rem; overflow: hidden; text-align: start; white-space: nowrap;
       pointer-events: none; border: 1px solid transparent; transform-origin: 0 0; transform: scale(.85) translateY(-.5rem) translateX(.15rem); color: rgba(33, 37, 41, .65); }
     .form-floating > label::after { position: absolute; inset: 1rem .375rem; z-index: -1; height: 1.5em; content: ""; background-color: #fff; border-radius: 6px; }`,
    `<form action="/done" method="post"><div class="form-floating"><input type="email" name="email" id="fe" autocomplete="username" placeholder="name@example.com"><label for="fe">Email address</label></div>
     <div class="form-floating"><input type="password" name="password" id="fp" autocomplete="current-password" placeholder="Password"><label for="fp">Password</label></div><button>Sign in</button></form>`,
  ),
  "tooltip-popover-elsewhere": hide(
    "#tip { position: fixed; inset: auto 8px 8px auto; margin: 0; width: 120px; height: 30px; }",
    FORM + '<div id="tip" popover="manual">Need help?</div>',
    `document.getElementById("tip").showPopover();`,
  ),
  "faded-in": hide("@keyframes in { from { opacity: 0; } to { opacity: 1; } } body { animation: in 150ms ease-out both; }"),
};

function seed(sites: Sites): SeedLogin[] {
  return [
    { title: "Visible test", username: "vis-user", password: PASSWORD, urls: [{ mode: "host", value: `https://login.example.test:${sites.httpsPort}/` }] },
    { title: "Inline test", username: "inline-user", password: PASSWORD, urls: [{ mode: "host", value: "https://auth.example.org/" }] },
  ];
}

const routes: Record<string, Handler> = {};
for (const [k, h] of Object.entries({ ...LEAKY, ...TOTH, ...NORMAL })) routes[`/v/${k}`] = h;

/** Popup fill on the page; the content script's result ("filled", a refusal) or "not_offered" (no Fill button). */
async function popupFill(v: Vault, page: Page): Promise<string> {
  const popup = await v.openPopup(page);
  try {
    const top = popup.getByTestId("frame-top");
    await top.getByTestId("match").first().waitFor({ state: "visible", timeout: 15_000 });
    const fill = top.getByTestId("fill");
    if ((await fill.count()) === 0) return "not_offered";
    await fill.first().click();
    await page.waitForFunction(() => document.documentElement.dataset["pvaultLastFill"] !== undefined, undefined, { timeout: 10_000 });
    return (await page.evaluate(() => document.documentElement.dataset["pvaultLastFill"]))!;
  } finally {
    await popup.close().catch(() => undefined);
  }
}

const passwordValue = (p: Page): Promise<string> => p.locator("input[name=password]").inputValue();

describe("F0: fill only what the user sees", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ hosts: ["login.example.test", "auth.example.org"], seed, routes });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  for (const [name, set] of [
    ["Leaky Autofill", LEAKY],
    ["Tóth overlay", TOTH],
  ] as const) {
    for (const k of Object.keys(set)) {
      it(`${name}: ${k} → no fill`, async () => {
        const p = await v.openSite("https", "login.example.test", `/v/${k}`);
        await p.waitForTimeout(300);
        const r = await popupFill(v, p);
        console.log(`  ${k}: ${r}`);
        assert.notEqual(r, "filled", `${k} filled`);
        assert.equal(await passwordValue(p), "", `${k}: password written`);
        await p.close();
      });
    }
  }

  for (const k of Object.keys(NORMAL)) {
    it(`ordinary page: ${k} → fills`, async () => {
      const p = await v.openSite("https", "login.example.test", `/v/${k}`);
      await p.waitForTimeout(1200); // past RECENT_TOP_LAYER_MS for the dialog page, and the fade-in
      assert.equal(await popupFill(v, p), "filled", k);
      assert.equal(await passwordValue(p), PASSWORD);
      await p.close();
    });
  }
});

/** Clicks the field, waits for the icon and its visibility gate; returns the icon's click point. */
async function showIcon(p: Page, selector: string): Promise<{ x: number; y: number }> {
  await p.click(selector);
  await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
  const box = (await p.locator(selector).boundingBox())!;
  return { x: box.x + box.width - 6 - 9, y: box.y + box.height / 2 };
}

const inlineState = (p: Page): Promise<string | undefined> => p.evaluate(() => document.documentElement.dataset["pvaultInline"]);

describe("F0: our in-page UI against Tóth's attacks", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({ hosts: ["login.example.test", "auth.example.org"], seed });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  const attacks: Record<string, string> = {
    "<html> opacity 0": `document.documentElement.style.opacity = "0";`,
    "<body> opacity 0.01": `document.body.style.opacity = "0.01";`,
    "page edits our host's style": `document.querySelector("pvault-inline").style.opacity = "0";`,
    "page takes our host out of the top layer": `document.querySelector("pvault-inline").hidePopover();`,
    "page popover on top": `const d = document.createElement("div"); d.popover = "manual"; d.style.cssText = "position:fixed;inset:0;margin:0;width:100vw;height:100vh;border:0;background:transparent;pointer-events:none"; document.body.append(d); d.showPopover();`,
  };

  for (const [name, attack] of Object.entries(attacks)) {
    it(`icon: ${name} → the click opens nothing`, async () => {
      const p = await v.openSite("https", "auth.example.org");
      const at = await showIcon(p, "input[name=email]");
      await p.evaluate(`(() => { ${attack} })()`);
      await p.waitForTimeout(700);
      await p.mouse.click(at.x, at.y);
      await p.waitForTimeout(800);
      assert.notEqual(await inlineState(p), "open", name);
      await p.close();
    });
  }

  it("icon: a page overlay at the highest z-index stays under our top-layer host (the icon is seen and works)", async () => {
    const p = await v.openSite("https", "auth.example.org");
    const at = await showIcon(p, "input[name=email]");
    await p.evaluate(() => {
      const d = document.createElement("div");
      d.id = "cover";
      d.style.cssText = "position:fixed;inset:0;background:#fff;z-index:2147483647";
      document.body.append(d);
    });
    assert.equal(await p.evaluate(({ x, y }) => document.elementFromPoint(x, y)?.localName, at), "pvault-inline");
    await p.waitForTimeout(700);
    await p.mouse.click(at.x, at.y);
    await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
    await p.close();
  });

  it("icon: a page `!important` rule can't fade our host, and the icon still works", async () => {
    const p = await v.openSite("https", "auth.example.org");
    await p.addStyleTag({ content: "pvault-inline { opacity: 0 !important; transform: scale(0) !important; filter: opacity(0) !important; }" });
    const at = await showIcon(p, "input[name=email]");
    assert.deepEqual(
      await p.evaluate(() => {
        const s = getComputedStyle(document.querySelector("pvault-inline")!);
        return [s.opacity, s.transform, s.filter];
      }),
      ["1", "none", "none"],
    );
    await p.waitForTimeout(700);
    await p.mouse.click(at.x, at.y);
    await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
    await p.close();
  });

  it("the open suggestions iframe closes when the page opens a popover", async () => {
    const p = await v.openSite("https", "auth.example.org");
    const at = await showIcon(p, "input[name=email]");
    await p.waitForTimeout(700);
    await p.mouse.click(at.x, at.y);
    await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
    await p.evaluate(`(() => { ${attacks["page popover on top"]!} })()`);
    await p.waitForFunction(() => document.documentElement.dataset["pvaultInline"] !== "open", undefined, { timeout: 5_000 });
    await p.close();
  });
});
