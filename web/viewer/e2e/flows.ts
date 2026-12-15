// Shared steps of the viewer e2e tests.

import assert from "node:assert/strict";
import type { Page } from "playwright-core";
import { startHarness, type Harness } from "./harness.js";
import { ORIGIN, openSession, type Session, until } from "./support.js";

export const BINARY = process.env["PVAULT_WEB_HARNESS"] ?? "";
export const DIST = process.env["PVAULT_VIEWER_DIST"] ?? "";

export async function start(viewport?: { width: number; height: number }): Promise<{ h: Harness; s: Session }> {
  const h = await startHarness(BINARY, DIST);
  const s = await openSession(h.state.api_base, viewport ? { viewport } : {});
  return { h, s };
}

export async function stop(h: Harness, s: Session): Promise<void> {
  await s.close();
  await h.stop();
}

export async function open(page: Page): Promise<void> {
  await page.goto(`${ORIGIN}/`);
  await page.locator("form.form").waitFor();
}

/** Fills the sign-in form and submits it. */
export async function submit(page: Page, username: string | null, mp: string): Promise<void> {
  if (username !== null) await page.fill("#wu", username);
  await page.fill("#wp", mp);
  await page.click("form.form button[type=submit]");
}

/** First sign-in on a profile: the fingerprint is shown, then the touch. Returns the fingerprint. */
export async function enrol(page: Page, username: string | null, mp: string): Promise<string> {
  await submit(page, username, mp);
  const fp = page.locator(".fact-fp dd.fp");
  await fp.waitFor({ timeout: 60_000 });
  const text = (await fp.textContent()) ?? "";
  assert.match(text, /^[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}$/);
  await page.getByRole("button", { name: "Touch your security key" }).click();
  await signedIn(page);
  return text;
}

export async function signedIn(page: Page): Promise<void> {
  await page.locator(".viewer .search-input").waitFor({ timeout: 60_000 });
  await until(async () => ((await page.locator("#status").textContent()) ?? "").startsWith("Read-only"), "the status line");
}

export async function login(page: Page, mp: string): Promise<void> {
  await submit(page, null, mp);
  await signedIn(page);
}

export async function openItem(page: Page, title: string): Promise<void> {
  await page.locator(".row", { has: page.locator(".row-title", { hasText: new RegExp(`^${title}$`) }) }).click();
  await page.locator(".item-title", { hasText: new RegExp(`^${title}$`) }).waitFor();
}

export async function hasCookie(s: Session): Promise<boolean> {
  return (await s.context.cookies(ORIGIN)).some((c) => c.name === "__Host-pvault");
}
