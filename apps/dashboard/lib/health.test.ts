import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { liveHealth } from "./health";
import { groups, sections, services } from "./inventory";

describe("dashboard", () => {
  it("describes the operations console", () => {
    const body = liveHealth();
    assert.equal(body.status, "ok");
    assert.equal(body.service, "dashboard");
    assert.equal(body.mode, "operations_console");
  });

  it("does not claim readiness for a service it does not check", () => {
    const gateway = services.find((service) => service.name === "Gateway");
    assert.ok(gateway);
    assert.doesNotMatch(gateway.readiness, /\bis ready\b/i);
    const intelligence = services.find((service) => service.name === "Intelligence");
    assert.ok(intelligence);
    assert.doesNotMatch(intelligence.readiness, /\bis ready\b/i);
  });

  it("lists the console sections with unique ids", () => {
    assert.deepEqual(
      sections.map((section) => section.name),
      ["Overview", "Requests", "Rejected", "Alerts", "Approvals", "Agents", "Policies", "Audit", "Chaos", "Test lab", "Members", "Account"],
    );
    assert.equal(new Set(sections.map((section) => section.id)).size, sections.length);
  });

  it("keeps each sidebar group together, in the declared order", () => {
    const order = sections.map((section) => groups.indexOf(section.group));
    assert.ok(order.every((value) => value >= 0));
    assert.deepEqual(order, [...order].sort((a, b) => a - b));
  });
});
