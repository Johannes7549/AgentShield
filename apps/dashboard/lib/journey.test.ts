import assert from "node:assert/strict";
import test from "node:test";
import { AUTHORIZE_PATH, EXECUTE_PATH, checkpoints, checksOf, eventLabel, pathFor, reasonLabel, stepLabel } from "./journey";

test("event types read as plain language", () => {
  assert.equal(eventLabel("request.rejected"), "Request refused before any decision");
  assert.equal(eventLabel("alert.acknowledged"), "Alert acknowledged");
  assert.equal(eventLabel("something.new"), "something.new");
});

test("steps and reasons have labels and fall back to readable text", () => {
  assert.equal(stepLabel("signature"), "Signature matches the agent's key");
  assert.equal(stepLabel("new_step"), "new step");
  assert.match(reasonLabel("replay"), /already used once/);
  assert.equal(reasonLabel(undefined), "");
  assert.equal(reasonLabel("brand_new"), "brand new");
});

test("checks are read from a payload and bad entries are skipped", () => {
  assert.deepEqual(
    checksOf({
      checks: [
        { step: "agent", status: "passed" },
        { step: "signature", status: "failed", detail: "bad" },
        { step: "x", status: "maybe" },
        "junk",
      ],
    }),
    [
      { step: "agent", status: "passed" },
      { step: "signature", status: "failed", detail: "bad" },
    ],
  );
  assert.deepEqual(checksOf({}), []);
  assert.deepEqual(checksOf(undefined), []);
});

test("a stopped request shows the rest of its path as not reached", () => {
  const recorded = checksOf({
    checks: [
      { step: "headers", status: "passed" },
      { step: "agent", status: "passed" },
      { step: "freshness", status: "passed" },
      { step: "signature", status: "failed" },
    ],
  });
  const all = checkpoints(recorded, AUTHORIZE_PATH);
  assert.equal(all.length, AUTHORIZE_PATH.length);
  assert.deepEqual(all.slice(4).map((check) => check.status), Array(AUTHORIZE_PATH.length - 4).fill("not_reached"));
});

test("a completed request is shown as recorded, with no invented steps", () => {
  const recorded = [
    { step: "decision", status: "passed" as const },
    { step: "tool", status: "passed" as const },
  ];
  assert.deepEqual(checkpoints(recorded, EXECUTE_PATH), recorded);
});

test("execute refusals and executions use the execute path", () => {
  assert.equal(pathFor("execute.refused", {}), EXECUTE_PATH);
  assert.equal(pathFor("request.rejected", { endpoint: "execute" }), EXECUTE_PATH);
  assert.equal(pathFor("request.rejected", { endpoint: "authorize" }), AUTHORIZE_PATH);
  assert.equal(pathFor("authorization.decided", {}), AUTHORIZE_PATH);
});
