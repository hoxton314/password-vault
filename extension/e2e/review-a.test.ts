// Phase 4 review A (docs/spec/review/phase4-extension-a.md): the reviewer's proof tests, turned into
// regression tests after the fixes. Each `it` now passes when the weakness is FIXED. Synthetic data only;
// nothing secret is logged.
//
// - P4A-1: an icon the page holds at opacity 0 doesn't open the picker; an open picker never follows its
//   field: when the page moves the field (and fires a synthetic resize) the picker closes instead of
//   moving under the next click, and nothing is filled.
// - P4A-2: a scripted submit with a script-set password raises no capture: no bar for any guess, so the
//   bar is no password oracle.
// - P4A-3: a scripted focus shows nothing, whether the vault is locked or unlocked and whether a login
//   matches; the icon needs a user action (and is then the same everywhere).

import assert from "node:assert/strict";
import { after, before, describe, it } from "node:test";
import type { Frame, Page } from "playwright-core";
import { type SeedLogin, type Vault, startVault } from "./flows.js";
import { LOGIN_PAGE, type Sites, html } from "./sites.js";

function seed(_sites: Sites): SeedLogin[] {
  return [
    {
      title: "Embedded sign-in",
      username: "framed-user",
      password: "synthetic-Frame-9z2",
      urls: [{ mode: "host", value: "https://auth.example.org/" }],
    },
  ];
}

// P4A-2: the page fills its own form with a guess and submits it by script (no user action), keeping
// itself on the page. The guess comes from the URL fragment.
const ORACLE_PAGE = LOGIN_PAGE.replace(
  "</body>",
  `<script>
document.querySelector("form").addEventListener("submit", (e) => e.preventDefault());
setTimeout(() => {
  document.querySelector("input[name=email]").value = "framed-user";
  document.querySelector("input[name=password]").value = decodeURIComponent(location.hash.slice(1));
  document.querySelector("button[type=submit]").click();
}, 1500);
</script></body>`,
);

// P4A-3: focuses its own password field by script and looks for our host element.
const PROBE_PAGE = LOGIN_PAGE.replace(
  "</body>",
  `<script>
setTimeout(() => {
  document.querySelector("input[name=password]").focus();
  setTimeout(() => {
    document.title = "probe:" + (document.querySelector("pvault-inline") !== null ? "icon" : "none");
  }, 1500);
}, 1500);
</script></body>`,
);

async function waitOffer(page: Page): Promise<void> {
  await page.waitForFunction(() => document.documentElement.dataset["pvaultOffer"] !== undefined, undefined, { timeout: 15_000 });
}

async function inlineFrame(page: Page): Promise<Frame> {
  for (let i = 0; i < 100; i++) {
    const f = page.frames().find((x) => x.url().endsWith("/inline.html"));
    if (f) return f;
    await page.waitForTimeout(100);
  }
  throw new Error("inline iframe not found");
}

describe("phase 4 review A proofs", () => {
  let v: Vault;

  before(async () => {
    v = await startVault({
      hosts: ["auth.example.org", "other.example.test"],
      seed,
      routes: { "/oracle": html(ORACLE_PAGE), "/probe": html(PROBE_PAGE) },
    });
    await v.enrol();
  });

  after(async () => {
    await v?.close();
  });

  it("P4A-1: an invisible icon doesn't open; the open picker closes when the page moves its field", async () => {
    const page = await v.openSite("https", "auth.example.org");
    await waitOffer(page);
    await page.click("input[name=email]");
    await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "icon", undefined, { timeout: 10_000 });
    const box = (await page.locator("input[name=email]").boundingBox())!;
    const iconAt = { x: box.x + box.width - 6 - 9, y: box.y + box.height / 2 };
    // The page makes our icon invisible (e.g. under its own "Accept cookies" button): a click doesn't open.
    await page.evaluate(() => {
      (document.querySelector("pvault-inline") as HTMLElement).style.opacity = "0";
    });
    await page.waitForTimeout(600);
    await page.mouse.click(iconAt.x, iconAt.y);
    await page.waitForTimeout(1000);
    assert.notEqual(await page.evaluate(() => document.documentElement.dataset["pvaultInline"]), "open", "invisible icon must not open");
    // Visible again: after its own visibility gate, the icon opens the picker.
    await page.evaluate(() => {
      (document.querySelector("pvault-inline") as HTMLElement).style.opacity = "1";
    });
    await page.click("input[name=email]");
    await page.waitForTimeout(600);
    await page.mouse.click(iconAt.x, iconAt.y);
    await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] === "open", undefined, { timeout: 10_000 });
    const frame = await inlineFrame(page);
    const row = frame.getByTestId("inline-match");
    await row.waitFor({ state: "visible", timeout: 10_000 });
    await page.waitForTimeout(1000);
    // The page moves its field 150 px down and fires a synthetic resize: the picker closes (it never
    // follows the field), so the next click has nothing to land on.
    await page.evaluate(() => {
      (document.querySelector("input[name=email]") as HTMLElement).style.marginTop = "150px";
      window.dispatchEvent(new Event("resize"));
    });
    await page.waitForFunction(() => document.documentElement.dataset["pvaultInline"] !== "open", undefined, { timeout: 2_000 });
    await row.click({ timeout: 1_000 }).catch(() => undefined);
    await page.waitForTimeout(800);
    assert.equal(await page.evaluate(() => document.documentElement.dataset["pvaultLastFill"]), undefined);
    assert.equal(await page.locator("input[name=password]").inputValue(), "");
    await page.close();
  });

  it("P4A-2: a scripted submit with a script-set password shows no bar, whatever the guess", async () => {
    const tryGuess = async (guess: string): Promise<boolean> => {
      const page = await v.context.newPage();
      await page.goto(v.sites.url("https", "auth.example.org", `/oracle#${encodeURIComponent(guess)}`));
      await page.waitForTimeout(6_000);
      const bar = await page.evaluate(() => document.querySelector("[data-pvault-save-bar]") !== null);
      await page.close();
      return bar;
    };
    assert.equal(await tryGuess("wrong-guess-1"), false, "wrong guess → no bar");
    assert.equal(await tryGuess("synthetic-Frame-9z2"), false, "right guess → no bar");
    assert.equal(await tryGuess("wrong-guess-2"), false, "wrong guess → no bar");
  });

  it("P4A-3: a scripted focus reveals neither matches nor the lock state", async () => {
    const probe = async (host: string): Promise<string> => {
      const page = await v.context.newPage();
      await page.goto(v.sites.url("https", host, "/probe"));
      await page.waitForFunction(() => document.title.startsWith("probe:"), undefined, { timeout: 15_000 });
      const t = await page.title();
      await page.close();
      return t;
    };
    assert.equal(await probe("auth.example.org"), "probe:none", "unlocked + a login for this host");
    assert.equal(await probe("other.example.test"), "probe:none", "unlocked + nothing for this host");
    await v.lock();
    await v.waitForWiped();
    assert.equal(await probe("other.example.test"), "probe:none", "locked");
  });
});
