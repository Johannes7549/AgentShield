import assert from "node:assert/strict";
import test from "node:test";
import type { Check } from "./journey";
import { gateState, gateX, lastReached, outcomeOf, runWasBlocked, stopIndex } from "./scene";

const blocked: Check[] = [
  { step: "headers", status: "passed" },
  { step: "signature", status: "failed", detail: "bad_signature" },
  { step: "replay", status: "not_reached" },
];
const allowed: Check[] = [
  { step: "headers", status: "passed" },
  { step: "policy", status: "passed" },
];

test("the stop is the first failed or held check", () => {
  assert.equal(stopIndex(blocked), 1);
  assert.equal(stopIndex(allowed), -1);
  assert.equal(lastReached(blocked), 1);
  assert.equal(lastReached(allowed), 1);
  assert.equal(stopIndex([{ step: "approval", status: "held" }]), 0);
});

test("gates ahead are idle, the current one scans, gates behind show the record", () => {
  assert.equal(gateState(blocked, 0, 1, false), "passed");
  assert.equal(gateState(blocked, 1, 1, false), "scanning");
  assert.equal(gateState(blocked, 2, 1, false), "idle");
  assert.equal(gateState(blocked, 0, -1, false), "idle");
});

test("once done, every gate shows what was recorded", () => {
  assert.deepEqual(
    blocked.map((_, index) => gateState(blocked, index, 1, true)),
    ["passed", "failed", "not_reached"],
  );
});

test("gates spread across the stage with margins", () => {
  assert.equal(gateX(0, 1), 50);
  assert.equal(gateX(0, 5), 8);
  assert.equal(gateX(4, 5), 92);
});

test("a run counts as blocked on a refusal or a deny decision", () => {
  assert.equal(runWasBlocked([{ http_status: 200, outcome: "allow" }, { http_status: 200, outcome: "ok" }]), false);
  assert.equal(runWasBlocked([{ http_status: 200, outcome: "allow" }, { http_status: 401, outcome: "unauthorized: x" }]), true);
  assert.equal(runWasBlocked([{ http_status: 200, outcome: "deny" }]), true);
});

test("outcome names what happened", () => {
  assert.equal(outcomeOf(blocked), "blocked");
  assert.equal(outcomeOf(allowed), "allowed");
  assert.equal(outcomeOf([{ step: "approval", status: "held" }]), "held");
});
