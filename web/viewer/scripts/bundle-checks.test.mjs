// The narrowed bundle rules still bite (orchestrator 2026-11-25, review I3 update): the one paste
// socket and the one revoked download URL pass; a second socket, an absolute ws/wss URL, or an
// object URL without its revoke fail the build. Run by `npm run test:unit`.

import assert from "node:assert/strict";
import { test } from "node:test";
import { checkBundle } from "./bundle-checks.mjs";

const SOCKET = "const w=new WebSocket(`wss://${location.host}/v1/ws`);";
const DOWNLOAD = "const u=URL.createObjectURL(b);a.href=u;setTimeout(()=>URL.revokeObjectURL(u),1e3);";
const GOOD = `${SOCKET}${DOWNLOAD}document.createElementNS("http://www.w3.org/2000/svg","svg");`;

test("the page as built passes: one paste socket, one revoked download URL", () => {
  assert.doesNotThrow(() => checkBundle(GOOD));
});

test("a second WebSocket fails the build", () => {
  assert.throws(() => checkBundle(`${GOOD}new WebSocket(\`wss://\${location.host}/v1/ws\`);`), /WebSocket/);
  assert.throws(() => checkBundle(`${GOOD}const W=WebSocket;`), /WebSocket/);
});

test("an absolute ws/wss URL fails the build", () => {
  assert.throws(() => checkBundle(`${DOWNLOAD}new WebSocket("wss://evil.example/x");`), /wss/);
  assert.throws(() => checkBundle(`${GOOD}const x="ws://127.0.0.1:1/";`), /wss/);
  assert.throws(() => checkBundle(`${GOOD}const x="wss://vault.example.com/v1/ws";`), /wss/);
  assert.throws(() => checkBundle(`${DOWNLOAD}new WebSocket(\`wss://\${location.host}/v1/other\`);`));
});

test("an object URL without its revoke (or a second one) fails the build", () => {
  assert.throws(() => checkBundle(`${SOCKET}const u=URL.createObjectURL(b);`), /object URL/);
  assert.throws(() => checkBundle(`${GOOD}URL.createObjectURL(c);`), /object URL/);
});

test("the older rules still hold", () => {
  for (const bad of ["e.innerHTML=x", "eval(x)", 'fetch("https://evil.example/")', "localStorage.x", "navigator.serviceWorker", "e.style.color=1", "new Worker(u)", "import(u)"]) {
    assert.throws(() => checkBundle(`${GOOD}${bad}`), undefined, bad);
  }
});
