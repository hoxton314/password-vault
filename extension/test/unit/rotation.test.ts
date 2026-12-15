// Phase 6 rotation, extension side: the parsers (PHASE6-IPC §6), the panel's requests and sender
// rules, the change-form field selection (M1/M5), the worker's task routing (documentId binding, the
// origin re-check input, `rotation_submitted` retried until ok, lock), the paired mapping and the
// standalone glue. Synthetic data only.

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { RotationService, type RotationDeps, upNextUrl } from "../../src/background/rotation.js";
import { pairedRotation } from "../../src/background/rotation-paired.js";
import { PAGE_ALLOWED, classifySender } from "../../src/background/senders.js";
import { classify, hintsOf, roleOf, sameOrigin, type PasswordFieldAttrs } from "../../src/content/rotation-form.js";
import { rotationHandlers } from "../../src/offscreen/rotation-host.js";
import { parsePageRequest, parseContentRequest } from "../../src/shared/messages.js";
import { CodeError } from "../../src/shared/port-rpc.js";
import { PRESETS, presetPolicy } from "../../src/shared/rotation-presets.js";
import {
  offersLearnUrl,
  parseCandidateView,
  parsePendingOpen,
  parseRotationContentMessage,
  parseRotationCurrent,
  parseRotationFillValues,
  parseRotationQueue,
  stepUrl,
} from "../../src/shared/rotation-types.js";
import { FAKE_CURRENT, FAKE_QUEUE, IID, VID, fakeWasm } from "./fake-wasm.js";

const ID = "abcdefghijklmnopabcdefghijklmnop";
const ORIGIN = `chrome-extension://${ID}`;

describe("rotation parsers (PHASE6-IPC §6)", () => {
  it("current: an object, null, or malformed (undefined)", () => {
    const c = parseRotationCurrent(JSON.stringify(FAKE_CURRENT));
    assert.ok(c);
    assert.equal(c.plan.steps[0]!.kind, "well_known");
    assert.equal(parseRotationCurrent("null"), null);
    assert.equal(parseRotationCurrent(null), null);
    assert.equal(parseRotationCurrent({ ...FAKE_CURRENT, revision: "1" }), undefined);
    assert.equal(parseRotationCurrent({ ...FAKE_CURRENT, plan: { steps: [{ kind: "learned", url: "javascript:alert(1)" }] } }), undefined);
    assert.equal(parseRotationCurrent("{"), undefined);
    // Additive fields from a newer core are dropped, not refused.
    assert.ok(parseRotationCurrent({ ...FAKE_CURRENT, extra: 1 }));
  });

  it("plan steps: the URL Open navigates to", () => {
    assert.equal(stepUrl({ kind: "learned", url: "https://a.example/pw" }), "https://a.example/pw");
    assert.equal(stepUrl({ kind: "heuristics", host: "a.example", root_url: null, checklist: [] }), null);
    assert.equal(stepUrl({ kind: "by_hand", site_url: "https://a.example/" }), "https://a.example/");
    assert.deepEqual(["learned", "quirks", "well_known", "heuristics", "by_hand"].map((k) => offersLearnUrl(k as never)), [false, false, true, true, true]);
  });

  it("queue, generate (never a password), fill values, pending open", () => {
    const q = parseRotationQueue(JSON.stringify(FAKE_QUEUE));
    assert.equal(q?.ready[0]?.why[0]?.label, "imported from a plain file");
    const g = parseCandidateView({ revision: 3, length: 24, entropy_bits: 150.2, policy_source: "default", page_rules_ignored: false, quirks_host: null, override_status: "absent" });
    assert.equal(g?.weak, false);
    assert.equal(Object.hasOwn(g!, "password"), false);
    assert.equal(parseCandidateView({ revision: 3 }), null);
    assert.equal(parseRotationFillValues({ username: null, current: null, candidate: "" }), null);
    assert.ok(parseRotationFillValues({ username: "u", current: "a", candidate: "b" }));
    assert.equal(parsePendingOpen(null), null);
    assert.deepEqual(parsePendingOpen({ vault_id: VID, item_id: IID, url: "https://login.example/settings" }), { vault_id: VID, item_id: IID, url: "https://login.example/settings" });
    // Navigation only, and only https (rule 2).
    assert.equal(parsePendingOpen({ vault_id: VID, item_id: IID, url: "http://login.example/" }), undefined);
  });
});

describe("panel requests and senders", () => {
  it("parses rotation.* page requests strictly", () => {
    assert.ok(parsePageRequest({ type: "rotation.panel" }));
    assert.ok(parsePageRequest({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }));
    assert.equal(parsePageRequest({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID, url: "https://x" }), null);
    assert.ok(parsePageRequest({ type: "rotation.preset", vaultId: VID, itemId: IID, preset: "alphanumeric" }));
    assert.equal(parsePageRequest({ type: "rotation.preset", vaultId: VID, itemId: IID, preset: "anything" }), null);
    const o = (outcome: string, snooze: unknown, reason: unknown, works: unknown): unknown => parsePageRequest({ type: "rotation.outcome", vaultId: VID, itemId: IID, outcome, snooze, reason, works });
    assert.ok(o("rotated", null, null, null));
    assert.ok(o("skip", "week", null, null));
    assert.equal(o("skip", null, null, null), null);
    assert.equal(o("rotated", "week", null, null), null);
    assert.ok(o("account_closed", null, "abandoned", null));
    assert.ok(o("resolve", null, null, "candidate"));
    assert.equal(o("resolve", null, null, "both"), null);
    assert.equal(o("delete", null, null, null), null);
    assert.ok(parsePageRequest({ type: "rotation.saveTyped", vaultId: VID, itemId: IID, password: [65, 66] }));
    assert.equal(parsePageRequest({ type: "rotation.saveTyped", vaultId: VID, itemId: IID, password: "AB" }), null);
    assert.equal(parsePageRequest({ type: "rotation.openStep", vaultId: VID, itemId: IID, step: 99 }), null);
  });

  it("content reports and worker → content task messages", () => {
    assert.ok(parseContentRequest({ type: "content.rotationForm", passwordrules: "minlength: 20;", minLength: null, maxLength: 64, fields: 3, login: false }));
    assert.equal(parseContentRequest({ type: "content.rotationForm", passwordrules: null, minLength: null, maxLength: null, fields: 3 }), null);
    assert.ok(parseRotationContentMessage({ type: "rotation.fill", origin: "https://a.example", current: null, candidate: "x" }));
    assert.equal(parseRotationContentMessage({ type: "rotation.fill", origin: "https://a.example", current: null, candidate: "" }), null);
    assert.equal(parseRotationContentMessage({ type: "rotation.fill", origin: "https://a.example", current: null, candidate: "x", submit: false }), null);
  });

  it("the side panel is its own page kind, with only its requests", () => {
    assert.deepEqual(classifySender({ id: ID, origin: ORIGIN, url: `${ORIGIN}/sidepanel.html`, tabId: undefined, tabUrl: undefined, frameId: undefined, documentId: undefined, documentLifecycle: undefined }, { id: ID, origin: ORIGIN }), {
      kind: "page",
      page: "sidepanel",
      tabId: undefined,
    });
    const sp = PAGE_ALLOWED.sidepanel;
    assert.ok(sp.includes("rotation.fillSubmit") && sp.includes("vault.reauth") && sp.includes("rotation.saveTyped"));
    for (const t of ["vault.copy", "unlock", "tab.fillFrame", "generated.copy", "pair.begin"] as const) assert.ok(!sp.includes(t), t);
    // The popup only reads the tab's rotation (for "Continue rotating"); it never fills one.
    assert.ok(PAGE_ALLOWED.popup.includes("rotation.panel"));
    assert.ok(!PAGE_ALLOWED.popup.includes("rotation.fillSubmit"));
    assert.ok(!PAGE_ALLOWED.setup.includes("rotation.panel"));
  });
});

const f = (p: Partial<PasswordFieldAttrs>): PasswordFieldAttrs => ({ autocomplete: "", name: "", id: "", placeholder: "", ariaLabel: "", label: "", ...p });

describe("change-form field selection (M1, M5)", () => {
  it("autocomplete decides first, then the words", () => {
    assert.equal(roleOf(f({ autocomplete: "current-password" })), "current");
    assert.equal(roleOf(f({ autocomplete: "section-x new-password" })), "new");
    assert.equal(roleOf(f({ name: "oldPassword" })), "current");
    assert.equal(roleOf(f({ label: "Confirm new password" })), "new");
    assert.equal(roleOf(f({ name: "password" })), "unknown");
  });

  it("old + new + confirm, unlabelled or labelled", () => {
    assert.deepEqual(classify([f({}), f({}), f({})]), ["current", "new", "new"]);
    assert.deepEqual(classify([f({ autocomplete: "current-password" }), f({ autocomplete: "new-password" }), f({ autocomplete: "new-password" })]), ["current", "new", "new"]);
    assert.deepEqual(classify([f({ autocomplete: "new-password" }), f({})]), ["new", "new"]);
    assert.deepEqual(classify([f({ autocomplete: "current-password" }), f({})]), ["current", "new"]);
  });

  it("refuses what it would have to guess, and plain login forms", () => {
    assert.equal(classify([f({}), f({})]), null);
    assert.equal(classify([f({ autocomplete: "current-password" })]), null);
    assert.equal(classify([f({})]), null);
    assert.equal(classify([f({ autocomplete: "current-password" }), f({ autocomplete: "current-password" }), f({ autocomplete: "new-password" })]), null);
  });

  it("hints: never pattern; lengths only when sane; origin re-check is exact", () => {
    assert.deepEqual(hintsOf("required: upper;", -1, 64), { passwordrules: "required: upper;", minLength: null, maxLength: 64 });
    assert.deepEqual(hintsOf(null, 8, 524288), { passwordrules: null, minLength: 8, maxLength: null });
    assert.equal(sameOrigin("https://a.example", "https://a.example"), true);
    assert.equal(sameOrigin("https://a.example", "https://a.example:444"), false);
  });

  it("Up next navigates to the entry's own host only", () => {
    assert.equal(upNextUrl("login.example.test"), "https://login.example.test/");
    assert.equal(upNextUrl(null), null);
    assert.equal(upNextUrl("evil.example/@x"), null);
    assert.equal(upNextUrl("a b"), null);
  });
});

// ---------------------------------------------------------------------------------------------------
// The worker side

interface Harness {
  svc: RotationService;
  calls: Array<{ method: string; params: Record<string, unknown> }>;
  sent: Array<{ tabId: number; documentId: string | null; message: Record<string, unknown> }>;
  nav: Array<[number, string]>;
  state: { name: string; paired: boolean; submittedFailures: number; current: unknown };
}

const TAB = 7;
const URL1 = "https://login.example/settings/password";

function harness(over: Partial<RotationDeps> = {}): Harness {
  const calls: Harness["calls"] = [];
  const sent: Harness["sent"] = [];
  const nav: Harness["nav"] = [];
  const state = { name: "unlocked", paired: false, submittedFailures: 0, current: { ...FAKE_CURRENT, state: "in_progress", sub_step: "candidate_saved", has_candidate: true } as unknown };
  let svc!: RotationService;
  const deps: RotationDeps = {
    vault: async (method, params) => {
      calls.push({ method, params: params as Record<string, unknown> });
      switch (method) {
        case "rotationCurrent":
          return (params as { url: string }).url.startsWith("https://login.example") ? state.current : null;
        case "rotationFillValues":
          return { username: "alice", current: "synthetic-old", candidate: "synthetic-new" };
        case "rotationSubmitted":
          if (state.submittedFailures-- > 0) throw new CodeError("transport");
          return { result: undefined, deviceState: "ZHM" };
        case "rotationQueue":
          return parseRotationQueue(FAKE_QUEUE);
        default:
          return { result: { ok: true }, deviceState: null };
      }
    },
    sessionState: () => state.name,
    paired: () => state.paired,
    activeTab: async () => ({ tabId: TAB, url: URL1 }),
    tabUrl: async () => URL1,
    navigate: async (tabId, url) => void nav.push([tabId, url]),
    createTab: async () => 9,
    sendToTab: async (tabId, message) => {
      sent.push({ tabId, documentId: null, message: message as Record<string, unknown> });
      // Two frames answer the probe: the top frame with a change form, a subframe with one too.
      svc.onFormReport({ tabId, frameId: 3, documentId: "SUB", url: "https://ads.example/x", topUrl: URL1 }, { type: "content.rotationForm", passwordrules: null, minLength: null, maxLength: null, fields: 2, login: false });
      svc.onFormReport({ tabId, frameId: 0, documentId: "TOPDOC", url: URL1, topUrl: undefined }, { type: "content.rotationForm", passwordrules: "minlength: 20;", minLength: 20, maxLength: 64, fields: 3, login: true });
    },
    sendToDocument: async (tabId, documentId, message) => {
      sent.push({ tabId, documentId, message: message as Record<string, unknown> });
      const t = (message as { type: string }).type;
      if (t === "rotation.fill") return { ok: true, result: "submitted" };
      if (t === "rotation.fillLogin") return { ok: true, result: "filled" };
      if (t === "rotation.observe") return { ok: true, result: "success_text" };
      return null;
    },
    setTabPanel: async () => undefined,
    setTabBadge: async () => undefined,
    persistDeviceState: async () => undefined,
    now: () => 1_000,
    sleep: async () => undefined,
    ...over,
  };
  svc = new RotationService(deps);
  return { svc, calls, sent, nav, state };
}

describe("RotationService (worker)", () => {
  it("Fill and submit: one task to the top frame's documentId with its origin, then submitted", async () => {
    const h = harness();
    const r = (await h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID })) as { result: string; suggestion: string };
    assert.equal(r.result, "submitted");
    const fills = h.sent.filter((s) => s.message["type"] === "rotation.fill");
    assert.equal(fills.length, 1);
    assert.equal(fills[0]!.documentId, "TOPDOC");
    assert.equal(fills[0]!.message["origin"], "https://login.example");
    // The values were asked for the frame's own URL (the item's rules decide, rule 2).
    const fv = h.calls.find((c) => c.method === "rotationFillValues")!;
    assert.deepEqual(fv.params, { vaultId: VID, itemId: IID, url: URL1, topUrl: null });
    await new Promise((r2) => setTimeout(r2, 0));
    assert.ok(h.calls.some((c) => c.method === "rotationSubmitted"));
    assert.equal(r.suggestion, "success_text");
    // The panel view carries no value.
    const v = JSON.stringify(await h.svc.panelView());
    assert.ok(!v.includes("synthetic-new") && !v.includes("synthetic-old"));
  });

  it("rotation_submitted is retried until it is acknowledged", async () => {
    const h = harness();
    h.state.submittedFailures = 3;
    await h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID });
    for (let i = 0; i < 20 && h.calls.filter((c) => c.method === "rotationSubmitted").length < 4; i++) await new Promise((r) => setTimeout(r, 0));
    assert.equal(h.calls.filter((c) => c.method === "rotationSubmitted").length, 4);
    assert.equal((await h.svc.panelView()).submitPending, false);
  });

  it("a refusal from the page is not submitted; a lock drops the values before delivery", async () => {
    const h = harness({
      sendToDocument: async (_t, _d, m) => ((m as { type: string }).type === "rotation.fill" ? { ok: true, result: "type_changed" } : null),
    });
    await assert.rejects(h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }), /type_changed/);
    assert.ok(!h.calls.some((c) => c.method === "rotationSubmitted"));

    const h2 = harness();
    const orig = h2.svc;
    h2.state.name = "unlocked";
    const p = orig.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID });
    orig.onLock();
    await assert.rejects(p);
    assert.ok(!h2.sent.some((s) => s.message["type"] === "rotation.fill"));
  });

  it("no fill off the item's page, and none without a candidate", async () => {
    const h = harness({ activeTab: async () => ({ tabId: TAB, url: "https://other.example/" }), tabUrl: async () => "https://other.example/" });
    await assert.rejects(h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }), /not_on_page/);
    const h2 = harness();
    h2.state.current = FAKE_CURRENT;
    await assert.rejects(h2.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }), /no_candidate/);
  });

  it("Generate: starts a pending item, sends the change form's hints, never `pattern`", async () => {
    const h = harness();
    h.state.current = FAKE_CURRENT;
    await h.svc.handlePage({ type: "rotation.generate", vaultId: VID, itemId: IID });
    const names = h.calls.map((c) => c.method);
    assert.ok(names.indexOf("rotationStart") < names.indexOf("rotationGenerate"));
    const g = h.calls.find((c) => c.method === "rotationGenerate")!;
    assert.deepEqual(g.params["pageHints"], { passwordrules: "minlength: 20;", min_length: 20, max_length: 64 });
  });

  it("a preset is stored as the item's override, then generate runs again", async () => {
    const h = harness();
    h.state.current = { ...FAKE_CURRENT, state: "in_progress", sub_step: "locating" };
    await h.svc.handlePage({ type: "rotation.preset", vaultId: VID, itemId: IID, preset: "max16" });
    const set = h.calls.find((c) => c.method === "rotationSetGeneratorPolicy")!;
    assert.deepEqual(set.params["policy"], presetPolicy("max16"));
    assert.ok(h.calls.findIndex((c) => c.method === "rotationGenerate") > h.calls.indexOf(set));
    assert.deepEqual(PRESETS.map((p) => p.label), ["Letters and digits only", "At most 16 characters"]);
    // The PHASE6-IPC §3 maps, exactly (core's policy_from_json tests build both).
    assert.deepEqual(presetPolicy("max16"), { max_length: 16 });
    assert.deepEqual(presetPolicy("alphanumeric"), { required: ["ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"] });
  });

  it("Open navigates only (https), This is the page records the step kind and locating time", async () => {
    let now = 1_000;
    const h = harness({ now: () => now });
    await h.svc.handlePage({ type: "rotation.openStep", vaultId: VID, itemId: IID, step: 0 });
    assert.deepEqual(h.nav, [[TAB, FAKE_CURRENT.plan.steps[0]!.url]]);
    now = 4_500;
    await h.svc.handlePage({ type: "rotation.found", vaultId: VID, itemId: IID, step: 0, url: URL1 });
    const d = h.calls.find((c) => c.method === "rotationRecordDiscovery")!;
    assert.deepEqual(d.params, { vaultId: VID, itemId: IID, foundBy: "well_known", locatingMs: 3_500 });
    // No fill call was made by navigating (rule 2).
    assert.ok(!h.calls.some((c) => c.method === "rotationFillValues"));
  });

  it("This is the page / Remember this page: refused once the tab is on another page than offered", async () => {
    let url = URL1;
    const h = harness({ activeTab: async () => ({ tabId: TAB, url }), tabUrl: async () => url });
    assert.equal((await h.svc.panelView()).pageUrl, URL1);
    // The panel offered it for URL1, the tab has moved on since.
    url = "https://login.example/settings/other";
    await assert.rejects(h.svc.handlePage({ type: "rotation.found", vaultId: VID, itemId: IID, step: 0, url: URL1 }), /page_changed/);
    assert.ok(!h.calls.some((c) => c.method === "rotationRecordDiscovery"));
    // Confirmed on the page the tab is on.
    await h.svc.handlePage({ type: "rotation.found", vaultId: VID, itemId: IID, step: 0, url });
    // Remember: only the page that was confirmed.
    url = "https://login.example/elsewhere";
    await assert.rejects(h.svc.handlePage({ type: "rotation.learnUrl", vaultId: VID, itemId: IID }), /page_changed/);
    assert.ok(!h.calls.some((c) => c.method === "rotationLearnUrl"));
    url = "https://login.example/settings/other";
    await h.svc.handlePage({ type: "rotation.learnUrl", vaultId: VID, itemId: IID });
    assert.equal(h.calls.find((c) => c.method === "rotationLearnUrl")!.params["url"], url);
  });

  it("P6E-5: a type change (after the fill or during the submit) sets the candidate aside and starts again; never submitted", async () => {
    for (const code of ["type_changed", "type_changed_submit"]) {
      const h = harness({
        sendToDocument: async (_t, _d, message) => ((message as { type: string }).type === "rotation.fill" ? { ok: true, result: code } : null),
      });
      await assert.rejects(h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }), new RegExp(code));
      const methods = h.calls.map((c) => c.method);
      const o = h.calls.find((c) => c.method === "rotationOutcome")!;
      assert.deepEqual(o.params, { vaultId: VID, itemId: IID, outcome: "abandon", snooze: null, reason: "type_changed", works: null });
      assert.ok(methods.lastIndexOf("rotationStart") > methods.indexOf("rotationOutcome"), "a new attempt: the next Generate makes a fresh candidate");
      assert.ok(!methods.includes("rotationSubmitted"));
      assert.equal((await h.svc.panelView()).candidate, null);
    }
  });

  it("P6E-2/3/4: refusals before or after the writes record nothing and keep the candidate", async () => {
    for (const code of ["submit_elsewhere", "no_submit", "form_invalid", "submit_unseen"]) {
      const h = harness({
        sendToDocument: async (_t, _d, message) => ((message as { type: string }).type === "rotation.fill" ? { ok: true, result: code } : null),
      });
      await assert.rejects(h.svc.handlePage({ type: "rotation.fillSubmit", vaultId: VID, itemId: IID }), new RegExp(code));
      const methods = h.calls.map((c) => c.method);
      assert.ok(!methods.includes("rotationSubmitted") && !methods.includes("rotationOutcome"), code);
    }
  });

  it("Verify fills the login form through fill_values which:candidate, into its documentId", async () => {
    const h = harness();
    h.state.current = { ...FAKE_CURRENT, state: "in_progress", sub_step: "submitted", has_candidate: true };
    await h.svc.handlePage({ type: "rotation.verifyFill", vaultId: VID, itemId: IID });
    const fv = h.calls.find((c) => c.method === "fillValues")!;
    assert.equal(fv.params["which"], "candidate");
    assert.equal(fv.params["allowSibling"], false);
    assert.ok(h.calls.some((c) => c.method === "rotationSetSubStep" && c.params["subStep"] === "verifying"));
    assert.equal(h.sent.find((s) => s.message["type"] === "rotation.fillLogin")?.documentId, "TOPDOC");
  });

  it("standalone Up next: start, then the entry's own host", async () => {
    const h = harness();
    h.state.current = null;
    const up = (await h.svc.handlePage({ type: "rotation.queue", dayStartMs: 0 })) as { entries: Array<{ title: string; why: string }> };
    assert.equal(up.entries[0]?.why, "imported from a plain file");
    await h.svc.handlePage({ type: "rotation.startFromQueue", vaultId: VID, itemId: IID });
    assert.ok(h.calls.some((c) => c.method === "rotationStart"));
    assert.deepEqual(h.nav, [[TAB, "https://login.example/"]]);
    assert.equal((await h.svc.panelView()).waitingHost, "login.example");
  });

  it("paired rotation_open: the pending open target in a new tab", async () => {
    const created: string[] = [];
    const h = harness({
      createTab: async (u) => (created.push(u), 9),
      vault: async (method) => (method === "rotationPendingOpen" ? { vault_id: VID, item_id: IID, url: "https://login.example/pw" } : null),
    });
    h.state.paired = true;
    await h.svc.onRotationOpen();
    assert.deepEqual(created, ["https://login.example/pw"]);
  });
});

describe("paired mapping (native messaging v2)", () => {
  it("maps methods to snake_case kinds, omits absent outcome arguments, zeroes typed bytes", async () => {
    const reqs: Array<[string, Record<string, unknown>]> = [];
    const d = {
      request: async (type: string, fields: Record<string, unknown>) => {
        reqs.push([type, fields]);
        if (type === "rotation_save_typed") return { revision: 2, length: 5, entropy_bits: 20, policy_source: "typed", page_rules_ignored: false, quirks_host: null, override_status: "absent", weak: true };
        return { type: "ok" };
      },
      activeTabUrl: async () => null,
      copyToClipboard: async () => undefined,
    };
    await pairedRotation(d as never, "rotationOutcome", { vaultId: VID, itemId: IID, outcome: "skip", snooze: "day", reason: null, works: null });
    assert.deepEqual(reqs[0], ["rotation_outcome", { vault_id: VID, item_id: IID, outcome: "skip", snooze: "day" }]);
    const pw = [104, 101, 108, 108, 111];
    const r = (await pairedRotation(d as never, "rotationSaveTyped", { vaultId: VID, itemId: IID, url: URL1, topUrl: null, password: pw })) as { result: { weak: boolean } };
    assert.equal(r.result.weak, true);
    assert.deepEqual(pw, [0, 0, 0, 0, 0]);
    assert.equal(reqs[1]![1]["password"], "hello");
    await pairedRotation(d as never, "rotationSetGeneratorPolicy", { vaultId: VID, itemId: IID, policy: presetPolicy("alphanumeric") });
    assert.equal(reqs[2]![0], "rotation_set_generator_policy");
    await assert.rejects(pairedRotation(d as never, "rotationNope", {}), /not_available_paired/);
  });
});

describe("standalone glue (offscreen rotation-host)", () => {
  it("passes page hints, refuses bad ones, and zeroes a typed password", async () => {
    const { api, log } = fakeWasm();
    const session = await api.VaultSession.unlock(async () => ({ status: 200, headers: [], body: new Uint8Array() }), "h", new Uint8Array(), new Uint8Array([1]), {
      alg: 1,
      publicKey: new Uint8Array(),
      sign: async () => new Uint8Array(),
    });
    const h = rotationHandlers(() => session);
    await h["rotationGenerate"]!({ vaultId: VID, itemId: IID, url: URL1, topUrl: null, pageHints: { passwordrules: null, min_length: 12, max_length: null } });
    assert.ok(log.calls.some((c) => c.includes('"min_length":12')));
    await assert.rejects(h["rotationGenerate"]!({ vaultId: VID, itemId: IID, url: URL1, topUrl: null, pageHints: { pattern: "[a-z]+" } }), /bad_request/);
    const pw = [115, 104, 111, 114, 116];
    const r = (await h["rotationSaveTyped"]!({ vaultId: VID, itemId: IID, url: URL1, topUrl: null, password: pw })) as { result: { weak: boolean } };
    assert.equal(r.result.weak, true);
    assert.deepEqual(pw, [0, 0, 0, 0, 0]);
    assert.ok(log.mps.at(-1)!.every((b) => b === 0));
    const cur = await h["rotationCurrent"]!({ url: "https://other.example/", topUrl: null });
    assert.equal(cur, null);
    await assert.rejects(h["rotationSetGeneratorPolicy"]!({ vaultId: VID, itemId: IID, policy: presetPolicy("max16") }), /not_available/);
  });
});
