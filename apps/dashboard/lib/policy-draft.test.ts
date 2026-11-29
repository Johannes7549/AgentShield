import assert from "node:assert/strict";
import test from "node:test";
import { POLICY_TEMPLATE, parsePolicyDraft } from "./policy-draft";

test("the template is a valid draft", () => {
  assert.equal(parsePolicyDraft(POLICY_TEMPLATE).ok, true);
});

test("drafts with mistakes get a specific message", () => {
  const cases: [string, RegExp][] = [
    ["{", /Not valid JSON/],
    ["[]", /must be a JSON object/],
    ["{}", /permissions is required/],
    [`{"permissions":{"allowed":[],"denied":[]}}`, /approval_required must be a list/],
    [`{"permissions":{"allowed":["Tickets"],"denied":[],"approval_required":[]}}`, /not an action/],
    [`{"permissions":{"allowed":["a.b"],"denied":["a.b"],"approval_required":[]}}`, /both allowed and denied/],
  ];
  for (const [text, message] of cases) {
    const result = parsePolicyDraft(text);
    assert.equal(result.ok, false, text);
    if (!result.ok) {
      assert.match(result.message, message);
    }
  }
});
