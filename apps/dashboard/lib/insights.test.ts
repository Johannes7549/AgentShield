import assert from "node:assert/strict";
import test from "node:test";
import { ago, brokenLinks, buckets, journeyVerdict, reasonCounts, verdictOf } from "./insights";

const at = (iso: string, type = "tool.executed", payload: Record<string, unknown> = {}) => ({
  event_type: type,
  occurred_at: iso,
  payload_redacted: payload,
});

test("verdictOf reads refusals, decisions and tool results", () => {
  assert.equal(verdictOf(at("", "request.rejected")), "refused");
  assert.equal(verdictOf(at("", "execute.refused")), "refused");
  assert.equal(verdictOf(at("", "authorization.decided", { outcome: "deny" })), "refused");
  assert.equal(verdictOf(at("", "authorization.decided", { outcome: "require_approval" })), "held");
  assert.equal(verdictOf(at("", "authorization.decided", { outcome: "allow" })), "allowed");
  assert.equal(verdictOf(at("", "tool.executed")), "allowed");
  assert.equal(verdictOf(at("", "alert.secret_in_arguments")), "held");
  assert.equal(verdictOf(at("", "member.invited")), "info");
});

test("journeyVerdict lets a refusal win, then a tool run, then a hold", () => {
  const allow = at("", "authorization.decided", { outcome: "allow" });
  const hold = at("", "authorization.decided", { outcome: "require_approval" });
  assert.equal(journeyVerdict([allow, at("", "execute.refused")]), "refused");
  assert.equal(journeyVerdict([hold, at("", "tool.executed")]), "allowed");
  assert.equal(journeyVerdict([hold]), "held");
  assert.equal(journeyVerdict([allow]), "allowed");
  assert.equal(journeyVerdict([]), "info");
});

test("buckets counts events into the window, oldest first", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  const events = [
    at("2026-01-01T11:59:00Z"),
    at("2026-01-01T11:58:00Z"),
    at("2026-01-01T11:01:00Z"),
    at("2026-01-01T10:00:00Z"), // before the window
    at("not a time"),
  ];
  assert.deepEqual(buckets(events, now, 4, 60 * 60 * 1000), [1, 0, 0, 2]);
  assert.deepEqual(
    buckets(events, now, 2, 60 * 60 * 1000, (event) => event.occurred_at.startsWith("2026-01-01T11:5")),
    [0, 2],
  );
});

test("reasonCounts groups by recorded reason, most common first", () => {
  const events = [
    at("", "request.rejected", { reason: "bad_signature" }),
    at("", "request.rejected", { reason: "replay" }),
    at("", "request.rejected", { reason: "bad_signature" }),
    at("", "execute.refused"),
  ];
  assert.deepEqual(reasonCounts(events), [
    { reason: "bad_signature", count: 2 },
    { reason: "execute.refused", count: 1 },
    { reason: "replay", count: 1 },
  ]);
});

test("brokenLinks finds a link that does not name the one before it", () => {
  const links = [
    { sequence: 3, prev_hash: "b", event_hash: "c" },
    { sequence: 2, prev_hash: "a", event_hash: "b" },
    { sequence: 1, prev_hash: "0", event_hash: "a" },
  ];
  assert.deepEqual(brokenLinks(links), []);
  assert.deepEqual(brokenLinks([{ ...links[0], prev_hash: "x" }, links[1], links[2]]), [3]);
  // A gap in the page is not reported as a break.
  assert.deepEqual(brokenLinks([links[0], links[2]]), []);
  // Postgres sends bigint sequences as strings.
  const asText = links.map((link) => ({ ...link, sequence: String(link.sequence) }));
  assert.deepEqual(brokenLinks(asText), []);
  assert.deepEqual(brokenLinks([{ ...asText[0], prev_hash: "x" }, asText[1], asText[2]]), [3]);
});

test("ago speaks in plain units", () => {
  const now = Date.parse("2026-01-01T12:00:00Z");
  assert.equal(ago("2026-01-01T11:59:50Z", now), "just now");
  assert.equal(ago("2026-01-01T11:55:00Z", now), "5 min ago");
  assert.equal(ago("2026-01-01T09:00:00Z", now), "3 h ago");
  assert.equal(ago("2025-12-30T12:00:00Z", now), "2 d ago");
  assert.equal(ago(null, now), "—");
});
