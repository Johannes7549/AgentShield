import assert from "node:assert/strict";
import test from "node:test";
import { controlPlanePath, hasNoBody, sameOriginWrite } from "./proxy-guard";

const url = "http://127.0.0.1:3000/api/control/v1/approvals/x/approve";

test("reads pass without an origin", () => {
  assert.equal(sameOriginWrite("GET", url, new Headers()), true);
  assert.equal(sameOriginWrite("head", url, new Headers()), true);
});

test("writes need the console's own origin", () => {
  const host = { host: "127.0.0.1:3000" };
  assert.equal(sameOriginWrite("POST", url, new Headers({ ...host, origin: "http://127.0.0.1:3000" }), undefined), true);
  assert.equal(sameOriginWrite("POST", url, new Headers({ ...host, origin: "https://evil.example" }), undefined), false);
  assert.equal(sameOriginWrite("PUT", url, new Headers({ ...host, origin: "http://127.0.0.1:3001" }), undefined), false);
  assert.equal(sameOriginWrite("POST", url, new Headers({ ...host, origin: "null" }), undefined), false);
});

test("the Host header decides the origin, not a rewritten request URL", () => {
  // Next.js may hand the route http://localhost:3000 while the browser used 127.0.0.1.
  const rewritten = "http://localhost:3000/api/session";
  const headers = new Headers({ host: "127.0.0.1:3000", origin: "http://127.0.0.1:3000" });
  assert.equal(sameOriginWrite("POST", rewritten, headers, undefined), true);
  assert.equal(
    sameOriginWrite("POST", rewritten, new Headers({ host: "127.0.0.1:3000", origin: "http://localhost:3000" }), undefined),
    false,
  );
});

test("a configured origin is accepted behind a proxy", () => {
  const headers = new Headers({ host: "dashboard:3000", origin: "https://console.example.com" });
  assert.equal(sameOriginWrite("POST", url, headers, "https://console.example.com/"), true);
  assert.equal(sameOriginWrite("POST", url, headers, undefined), false);
});

test("a write without Origin needs Sec-Fetch-Site same-origin", () => {
  assert.equal(sameOriginWrite("POST", url, new Headers(), undefined), false);
  assert.equal(sameOriginWrite("POST", url, new Headers({ "sec-fetch-site": "cross-site" }), undefined), false);
  assert.equal(sameOriginWrite("POST", url, new Headers({ "sec-fetch-site": "same-origin" }), undefined), true);
});

test("only versioned API paths with plain segments are proxied", () => {
  assert.equal(controlPlanePath(["v1", "agents"]), "/api/v1/agents");
  assert.equal(
    controlPlanePath(["v1", "approvals", "55555555-5555-4555-8555-555555555555", "approve"]),
    "/api/v1/approvals/55555555-5555-4555-8555-555555555555/approve",
  );
  assert.equal(controlPlanePath(["v1"]), null);
  assert.equal(controlPlanePath(["v2", "agents"]), null);
  assert.equal(controlPlanePath(["health", "ready"]), null);
  assert.equal(controlPlanePath(["v1", ".."]), null);
  assert.equal(controlPlanePath(["v1", "agents%2F..%2Fsessions"]), null);
  assert.equal(controlPlanePath(["v1", "a", "b", "c", "d", "e", "f"]), null);
});

test("bodiless statuses are passed through without a body", () => {
  for (const status of [204, 205, 304]) {
    assert.equal(hasNoBody(status), true);
    // The proxy builds exactly this. It must not throw.
    assert.doesNotThrow(() => new Response(null, { status }));
  }
  assert.throws(() => new Response("", { status: 204 }));
  assert.equal(hasNoBody(200), false);
});
