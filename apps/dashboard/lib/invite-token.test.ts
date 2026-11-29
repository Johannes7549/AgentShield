import assert from "node:assert/strict";
import test from "node:test";
import { tokenFromHash } from "./invite-token";

const token = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNO_-";

test("reads the token from the link fragment", () => {
  assert.equal(tokenFromHash(`#token=${token}`), token);
  assert.equal(tokenFromHash(`token=${token}`), token);
});

test("ignores anything that is not a well-formed token", () => {
  assert.equal(tokenFromHash(""), null);
  assert.equal(tokenFromHash("#token=short"), null);
  assert.equal(tokenFromHash(`#token=${token}x`), null);
  assert.equal(tokenFromHash("#token=<script>alert(1)</script>"), null);
  assert.equal(tokenFromHash(`#other=${token}`), null);
});
