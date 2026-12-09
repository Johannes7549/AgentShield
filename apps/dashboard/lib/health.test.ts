import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { liveHealth } from "./health";
import { sections, services } from "./inventory";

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
      ["Overview", "Requests", "Rejected", "Approvals", "Alerts", "Agents", "Policies", "Chaos", "Test lab", "Audit", "Members", "Account"],
    );
    assert.equal(new Set(sections.map((section) => section.id)).size, sections.length);
  });
});
